package main

import (
	"archive/tar"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	netsmtp "net/smtp"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
)

// ---------- storage, durability, migrations ----------

// testMessage is a small message with CJK text and a header the search index covers.
const testMessage = "From: Alice <alice@sender.example>\r\nTo: Bob <bob@example.com>\r\n" +
	"Subject: =?utf-8?b?5Y+R56Wo?= March\r\nDate: Mon, 02 Mar 2026 10:00:00 +0000\r\nMessage-ID: <m1@sender.example>\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n\r\n您好，附上发票编号 INV-2026-0042，请查收。\r\n"

func setupDomain(t *testing.T, app *App) (owner, bob *User) {
	t.Helper()
	owner = mustUser(t, app, &User{Username: "owner", IsAdmin: true})
	bob = mustUser(t, app, &User{Username: "bob"})
	if err := app.store.CreateDomain(&Domain{Name: "example.com", OwnerID: owner.ID, DKIMSelector: "s", DKIMKeyPEM: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := app.store.CreateRoute("bob@example.com", bob.ID, false); err != nil {
		t.Fatal(err)
	}
	return owner, bob
}

func deliverLocal(t *testing.T, app *App, raw string, rcpts ...string) {
	t.Helper()
	sp, err := app.store.SpoolBytes([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	if err := app.Deliver(context.Background(), &Inbound{MailFrom: "alice@sender.example", Rcpts: rcpts, Msg: sp, Local: true}); err != nil {
		t.Fatal(err)
	}
}

func inbox(t *testing.T, app *App, u *User) (*Mailbox, []*Message) {
	t.Helper()
	mb, err := app.store.EnsureMailbox(u.ID, "INBOX")
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := app.store.MessagesByUID(mb.ID)
	if err != nil {
		t.Fatal(err)
	}
	return mb, msgs
}

func TestDeliveryStoresOneFileAndCollectsIt(t *testing.T) {
	app := newTestApp(t)
	owner, bob := setupDomain(t, app)
	deliverLocal(t, app, testMessage, "anyone@example.com", "bob@example.com")

	var files int
	app.store.db.QueryRow(`SELECT COUNT(DISTINCT blob_id) FROM messages`).Scan(&files)
	if files != 1 {
		t.Fatalf("%d message files for one message to two recipients, want 1", files)
	}
	_, om := inbox(t, app, owner)
	bmb, bm := inbox(t, app, bob)
	if len(om) != 1 || len(bm) != 1 {
		t.Fatalf("owner has %d, bob has %d messages", len(om), len(bm))
	}
	raw, err := app.store.ReadMessage(bm[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(raw), "Return-Path: <alice@sender.example>\r\nDelivered-To: bob@example.com\r\n") ||
		!strings.HasSuffix(string(raw), testMessage) || int64(len(raw)) != bm[0].Size {
		t.Errorf("bob's copy is wrong (size %d, len %d):\n%s", bm[0].Size, len(raw), raw)
	}
	if h := app.store.Header(bm[0].ID); !strings.Contains(string(h), "Delivered-To: bob@example.com") || strings.Contains(string(h), "发票编号") {
		t.Errorf("cached header: %q", h)
	}
	if bm[0].Subject != "发票 March" || bm[0].ToAddrs != "Bob <bob@example.com>" || bm[0].SentDate.IsZero() {
		t.Errorf("metadata: %+v", bm[0])
	}

	// Search uses the index: long terms through FTS, short ones by scanning the text.
	for _, q := range []string{"发票编号", "发票", "inv-2026", "march", `"请查收"`, "alice"} {
		got, err := app.store.SearchMailbox(bmb.ID, q, 10)
		if err != nil || len(got) != 1 {
			t.Errorf("search %q: %d results, %v", q, len(got), err)
		}
	}
	if got, _ := app.store.SearchMailbox(bmb.ID, "invoice", 10); len(got) != 0 {
		t.Errorf("search for an absent word found %d", len(got))
	}

	// The file outlives one deletion and goes after the last, past the grace period.
	blob := bm[0].BlobID
	sweep := func() {
		app.store.db.Exec(`UPDATE blob_gc SET since=0`)
		if _, err := app.store.SweepBlobs(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if err := app.store.DeleteMessages(bm); err != nil {
		t.Fatal(err)
	}
	sweep()
	if ok, _ := app.store.blobs.Exists(context.Background(), blob); !ok {
		t.Fatal("file removed while the owner's copy still uses it")
	}
	app.store.DeleteMessages(om)
	if ok, _ := app.store.blobs.Exists(context.Background(), blob); !ok {
		t.Fatal("file removed before the grace period")
	}
	sweep()
	if ok, _ := app.store.blobs.Exists(context.Background(), blob); ok {
		t.Error("unreferenced file was not removed")
	}
}

func TestSpoolLimit(t *testing.T) {
	app := newTestApp(t)
	if _, err := app.store.NewSpool(strings.NewReader(strings.Repeat("x", 101)), 100); !errors.Is(err, errTooLarge) {
		t.Errorf("101 bytes with limit 100: %v", err)
	}
	sp, err := app.store.NewSpool(strings.NewReader(strings.Repeat("x", 100)), 100)
	if err != nil {
		t.Fatal(err)
	}
	sp.Close()
	if left, _ := os.ReadDir(app.store.spoolDir); len(left) != 0 {
		t.Errorf("spool files left behind: %v", left)
	}
}

// A data directory written by the first release must open, keep its mail readable and
// get indexed for search.
func TestUpgradeFromFirstRelease(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "domailm.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schemaV1); err != nil {
		t.Fatal(err)
	}
	// v1 stored the whole message, trace headers included, as one file per recipient.
	raw := "Return-Path: <alice@sender.example>\r\nDelivered-To: bob@example.com\r\n" + testMessage
	sum := sha256.Sum256([]byte(raw))
	id := fmt.Sprintf("%x", sum)
	os.MkdirAll(filepath.Join(dir, "blobs", id[:2]), 0o700)
	if err := os.WriteFile(filepath.Join(dir, "blobs", id[:2], id), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	mustExec(`INSERT INTO users(id, username, password_hash, created_at) VALUES(1, 'bob', '', 0)`)
	mustExec(`INSERT INTO mailboxes(id, user_id, name, uidvalidity, uidnext) VALUES(1, 1, 'INBOX', 7, 2)`)
	mustExec(`INSERT INTO messages(mailbox_id, uid, flags, internal_date, size, blob_id, rcpt_to, mail_from, from_addr, from_name, subject, message_id)
		VALUES(1, 1, '\Seen', 1772445600, ?, ?, 'bob@example.com', 'alice@sender.example', 'alice@sender.example', 'Alice', '发票 March', 'm1@sender.example')`, len(raw), id)
	db.Close()

	s, err := OpenStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := userVersion(s.db); v != schemaVersion() {
		t.Errorf("schema v%d after upgrade, want v%d", v, schemaVersion())
	}
	backups, _ := os.ReadDir(filepath.Join(dir, "backups"))
	if len(backups) != 1 {
		t.Errorf("%d backups before the upgrade, want 1", len(backups))
	}
	mb, _ := s.MailboxByName(1, "INBOX")
	msgs, _ := s.MessagesByUID(mb.ID)
	if len(msgs) != 1 {
		t.Fatalf("%d messages after upgrade", len(msgs))
	}
	got, err := s.ReadMessage(msgs[0])
	if err != nil || string(got) != raw {
		t.Fatalf("old message unreadable: %v %q", err, got)
	}
	if n, _ := s.SearchMailbox(mb.ID, "发票编号", 10); len(n) != 0 {
		t.Error("found before indexing?")
	}
	if n, err := s.IndexPending(context.Background(), 10); n != 1 || err != nil {
		t.Fatalf("indexed %d, %v", n, err)
	}
	if n, _ := s.SearchMailbox(mb.ID, "发票编号", 10); len(n) != 1 {
		t.Error("old message not searchable after indexing")
	}
	msgs, _ = s.MessagesByUID(mb.ID)
	if msgs[0].ToAddrs == "" || msgs[0].SentDate.IsZero() || s.Header(msgs[0].ID) == nil {
		t.Errorf("indexer did not fill in metadata: %+v", msgs[0])
	}
	// v5: existing users follow their browser's language until they choose one.
	if u, err := s.UserByID(1); err != nil || u.Lang != "" {
		t.Errorf("user after upgrade: %+v, %v", u, err)
	}
	if err := s.SetUserLang(1, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.UserByID(1); u.Lang != "zh-CN" {
		t.Errorf("language %q after choosing zh-CN", u.Lang)
	}
	if err := s.SetUserLang(1, "xx"); err == nil {
		t.Error("unknown language accepted")
	}
	s.Close()

	// Opening again neither migrates nor backs up again.
	s, err = OpenStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if backups, _ := os.ReadDir(filepath.Join(dir, "backups")); len(backups) != 1 {
		t.Errorf("%d backups after reopening", len(backups))
	}
	// A database from a newer release is refused rather than damaged.
	s.db.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, schemaVersion()+1))
	s.Close()
	if _, err := OpenStore(dir, nil); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Errorf("newer schema: %v", err)
	}
}

func TestBackupArchive(t *testing.T) {
	app := newTestApp(t)
	setupDomain(t, app)
	deliverLocal(t, app, testMessage, "bob@example.com")
	out := filepath.Join(t.TempDir(), "b.tar")
	if err := cmdBackup([]string{"-data", app.store.dir, "-out", out}); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	names := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names[h.Name] = true
	}
	var blob string
	app.store.db.QueryRow(`SELECT blob_id FROM messages`).Scan(&blob)
	if !names["domailm.db"] || !names["blobs/"+blob[:2]+"/"+blob] {
		t.Errorf("archive holds %v", names)
	}
	for n := range names {
		if strings.HasPrefix(n, "spool") || strings.HasPrefix(n, "domailm.db-") || n == "domailm.lock" {
			t.Errorf("archive should not hold %s", n)
		}
	}
}

func TestStorageMigrateToS3AndBack(t *testing.T) {
	app := newTestApp(t)
	setupDomain(t, app)
	deliverLocal(t, app, testMessage, "bob@example.com")
	dir := app.store.dir
	app.store.Close()

	fake := &fakeS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	t.Setenv("DOMAILM_S3_ENDPOINT", srv.URL)
	t.Setenv("DOMAILM_S3_BUCKET", "bucket")
	t.Setenv("DOMAILM_S3_ACCESS_KEY", "ak")
	t.Setenv("DOMAILM_S3_SECRET_KEY", "sk")
	t.Setenv("DOMAILM_S3_PATH_STYLE", "1")

	if err := cmdStorage([]string{"migrate", "-data", dir, "-to", "s3"}); err != nil {
		t.Fatal(err)
	}
	if len(fake.objects) != 1 {
		t.Fatalf("%d objects in the bucket", len(fake.objects))
	}
	// Starting on local storage is now refused; starting on S3 works and reads the mail.
	if _, err := OpenStore(dir, nil); err == nil {
		t.Error("opened with local storage after moving to S3")
	}
	var cfg Config
	loadS3Env(&cfg)
	blobs, err := blobStoreFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(dir, blobs)
	if err != nil {
		t.Fatal(err)
	}
	var m *Message
	msgs, _ := s.queryMessages(`SELECT ` + messageCols + ` FROM messages`)
	m = msgs[0]
	// Remove the local copy to prove the read comes from the bucket.
	os.RemoveAll(filepath.Join(dir, "blobs"))
	if raw, err := s.ReadMessage(m); err != nil || !strings.HasSuffix(string(raw), testMessage) {
		t.Fatalf("read from S3: %v", err)
	}
	s.Close()

	if err := cmdStorage([]string{"migrate", "-data", dir, "-to", "local"}); err != nil {
		t.Fatal(err)
	}
	s, err = OpenStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if raw, err := s.ReadMessage(m); err != nil || !strings.HasSuffix(string(raw), testMessage) {
		t.Fatalf("read after moving back: %v", err)
	}
}

// ---------- bans, greylisting, scoring ----------

func TestGuardBansEscalateAndPersist(t *testing.T) {
	app := newTestApp(t)
	g := app.guard
	clock := time.Unix(1_800_000_000, 0)
	g.now = func() time.Time { return clock }
	ip := net.ParseIP("203.0.113.9")
	for i := 1; i < 10; i++ {
		if g.Offense(ip, "auth") {
			t.Fatalf("banned after %d failures", i)
		}
	}
	if !g.Offense(ip, "auth") {
		t.Fatal("not banned after 10 failed logins")
	}
	if b, _ := g.Banned(ip); !b {
		t.Fatal("Banned = false")
	}
	// A fresh guard (a restart) still knows.
	g2 := newGuard(app.store)
	g2.now = g.now
	if b, _ := g2.Banned(ip); !b {
		t.Error("ban lost on restart")
	}
	// The second ban lasts four times as long.
	g.Unban(ip.String())
	if b, _ := g.Banned(ip); b {
		t.Fatal("still banned after Unban")
	}
	for range 10 {
		g.Offense(ip, "auth")
	}
	bans, _ := app.store.Bans()
	if len(bans) != 1 || bans[0].Expires.Sub(clock) != 4*time.Hour || bans[0].Count != 2 {
		t.Errorf("second ban: %+v", bans)
	}
	// IPv6 is counted per /64.
	for i := range 3 {
		g.Offense(net.ParseIP(fmt.Sprintf("2001:db8:1:2::%d", i+1)), "relay")
	}
	if b, _ := g.Banned(net.ParseIP("2001:db8:1:2:ffff::1")); !b {
		t.Error("IPv6 /64 not banned")
	}
	// Allowlisted addresses are never banned.
	app.store.Set("ip_allowlist", "198.51.100.0/24")
	g.reload()
	friend := net.ParseIP("198.51.100.20")
	for range 50 {
		g.Offense(friend, "auth")
	}
	if b, _ := g.Banned(friend); b {
		t.Error("allowlisted address banned")
	}
	if err := g.BanManual("not-an-ip", ""); err == nil {
		t.Error("BanManual accepted garbage")
	}
	// Offenses that are too old to count are forgotten.
	g.Offense(net.ParseIP("192.0.2.1"), "rcpt")
	clock = clock.Add(2 * time.Hour)
	g.reload()
	g.mu.Lock()
	left := len(g.offenses)
	g.mu.Unlock()
	if left != 0 {
		t.Errorf("%d stale offense entries kept", left)
	}
}

func TestListenerGlobalLimit(t *testing.T) {
	app := newTestApp(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gl := app.guard.Listener(ln, listenerLimits{perIP: 1, global: 1, tooMany: "421 busy\r\n"})
	defer gl.Close()
	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := gl.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	c1, _ := net.Dial("tcp", ln.Addr().String())
	defer c1.Close()
	first := <-accepted
	c2, _ := net.Dial("tcp", ln.Addr().String())
	defer c2.Close()
	c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, _ := io.ReadAll(c2)
	if string(line) != "421 busy\r\n" {
		t.Errorf("second connection got %q", line)
	}
	// Closing the first frees the slot.
	first.Close()
	c3, _ := net.Dial("tcp", ln.Addr().String())
	defer c3.Close()
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Error("slot not released")
	}
}

func TestGreylist(t *testing.T) {
	app := newTestApp(t)
	s := app.store
	ip := net.ParseIP("192.0.2.10")
	t0 := time.Now()
	if !s.greylisted(ip, "a@x.example", "bob@example.com", t0) {
		t.Fatal("first attempt not deferred")
	}
	if !s.greylisted(ip, "a@x.example", "bob@example.com", t0.Add(time.Minute)) {
		t.Error("retry after a minute accepted")
	}
	if s.greylisted(ip, "a@x.example", "bob@example.com", t0.Add(6*time.Minute)) {
		t.Error("retry after the delay deferred")
	}
	// The sending network is now known: other senders from it pass at once.
	if s.greylisted(net.ParseIP("192.0.2.77"), "other@y.example", "owner@example.com", t0.Add(7*time.Minute)) {
		t.Error("known network deferred again")
	}
}

func TestSpamScore(t *testing.T) {
	app := newTestApp(t)
	set := app.spamSettings()
	hdr := func(raw string) MailContent { return parseContent(strings.NewReader(raw)) }
	facts := func(raw string, auth AuthCheck) messageFacts {
		h, _ := readHeader([]byte(raw))
		return messageFacts{Helo: "mx.sender.example", Auth: auth, Header: h, Content: hdr(raw),
			Conn: connInfo{IP: net.ParseIP("192.0.2.1"), PTR: "mx.sender.example", FCrDNS: true}}
	}
	good := AuthCheck{SPF: "pass", DKIM: "pass", DMARC: "pass", Aligned: true}
	if v := app.scoreMessage(facts(testMessage, good), set); v.Score >= set.JunkScore || v.Reject != "" {
		t.Errorf("clean message: %s %q", v.Summary(), v.Reject)
	}
	bad := AuthCheck{SPF: "fail", DKIM: "none", DMARC: "fail", Policy: "reject"}
	if v := app.scoreMessage(facts(testMessage, bad), set); v.Reject == "" {
		t.Errorf("DMARC p=reject failure accepted: %s", v.Summary())
	}
	q := AuthCheck{SPF: "softfail", DMARC: "fail", Policy: "quarantine"}
	if v := app.scoreMessage(facts(testMessage, q), set); v.Score < set.JunkScore || v.Reject != "" {
		t.Errorf("DMARC quarantine: %s %q", v.Summary(), v.Reject)
	}
	spoof := strings.Replace(testMessage, "From: Alice <alice@sender.example>", `From: "service@paypal.com" <alice@sender.example>`, 1)
	if v := app.scoreMessage(facts(spoof, good), set); !strings.Contains(v.Summary(), "FROM_DISPLAY_SPOOF") {
		t.Errorf("display-name spoof not seen: %s", v.Summary())
	}
	exe := "From: a@sender.example\r\nSubject: invoice\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
		"--b\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n--b\r\nContent-Type: application/octet-stream\r\n" +
		"Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n\r\nMZ\r\n--b--\r\n"
	if v := app.scoreMessage(facts(exe, good), set); !strings.Contains(v.Reject, "invoice.pdf.exe") {
		t.Errorf("executable attachment: %q", v.Reject)
	}
	// Mail claiming to be from our own domain without authentication is suspicious.
	f := facts(testMessage, AuthCheck{SPF: "none", DKIM: "none", DMARC: "none"})
	f.OwnFrom = true
	if v := app.scoreMessage(f, set); !strings.Contains(v.Summary(), "FROM_OWN_DOMAIN_UNAUTH") {
		t.Errorf("own-domain forgery: %s", v.Summary())
	}
}

func TestSMTPRejections(t *testing.T) {
	app := newTestApp(t)
	setupDomain(t, app)
	app.cfg.MaxMessageBytes = 1 << 10
	free := func() string {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		defer ln.Close()
		return ln.Addr().String()
	}
	app.cfg.SMTPAddr, app.cfg.SubmissionAddr, app.cfg.SMTPSAddr = free(), free(), free()
	errc := make(chan error, 3)
	app.startSMTP(errc)
	var c *netsmtp.Client
	var err error
	for range 50 {
		if c, err = netsmtp.Dial(app.cfg.SMTPAddr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Mail("a@sender.example"); err != nil {
		t.Fatal(err)
	}
	code := func(err error) int {
		var te interface{ Error() string }
		if errors.As(err, &te) {
			var n int
			fmt.Sscanf(err.Error(), "%d", &n)
			return n
		}
		return 0
	}
	if err := c.Rcpt("someone@elsewhere.example"); code(err) != 554 {
		t.Errorf("relay attempt: %v", err)
	}
	if err := c.Rcpt("bob@example.com"); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, "Subject: big\r\n\r\n"+strings.Repeat(strings.Repeat("x", 70)+"\r\n", 60))
	if err := w.Close(); code(err) != 552 {
		t.Errorf("oversized message: %v", err)
	}
	// A line longer than SMTP allows is refused permanently, not deferred.
	c.Reset()
	c.Mail("a@sender.example")
	c.Rcpt("bob@example.com")
	w, err = c.Data()
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, "Subject: long\r\n\r\n"+strings.Repeat("y", 3000)+"\r\n")
	if err := w.Close(); code(err)/100 != 5 {
		t.Errorf("over-long line: %v", err)
	}
}

// ---------- outbound TLS ----------

// testCert makes a certificate for localhost, signed by ca (or self-signed when ca is nil).
func testCert(t *testing.T, ca *tls.Certificate, isCA bool) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: isCA}
	if !isCA {
		tmpl.DNSNames = []string{"localhost"}
	}
	parent, signer := tmpl, any(key)
	var chain [][]byte
	if ca != nil {
		parent = ca.Leaf
		signer = ca.PrivateKey
		chain = ca.Certificate
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: append([][]byte{der}, chain...), PrivateKey: key, Leaf: leaf}
}

type sinkBackend struct {
	mu  sync.Mutex
	got []string
}

type sinkSession struct{ b *sinkBackend }

func (b *sinkBackend) NewSession(*smtp.Conn) (smtp.Session, error) { return &sinkSession{b}, nil }
func (s *sinkSession) Mail(string, *smtp.MailOptions) error        { return nil }
func (s *sinkSession) Rcpt(string, *smtp.RcptOptions) error        { return nil }
func (s *sinkSession) Reset()                                      {}
func (s *sinkSession) Logout() error                               { return nil }
func (s *sinkSession) Data(r io.Reader) error {
	b, _ := io.ReadAll(r)
	s.b.mu.Lock()
	s.b.got = append(s.b.got, string(b))
	s.b.mu.Unlock()
	return nil
}

// startSink runs an SMTP server that accepts everything; it offers STARTTLS when tc is
// not nil.
func startSink(t *testing.T, tc *tls.Config) (string, *sinkBackend) {
	t.Helper()
	be := &sinkBackend{}
	srv := smtp.NewServer(be)
	srv.Domain = "localhost"
	srv.AllowInsecureAuth = true
	srv.TLSConfig = tc
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String(), be
}

func TestOutboundTLSVerification(t *testing.T) {
	app := newTestApp(t)
	self := testCert(t, nil, false)
	ca := testCert(t, nil, true)
	issued := testCert(t, &ca, false)
	spki := sha256.Sum256(self.Leaf.RawSubjectPublicKeyInfo)
	caHash := sha256.Sum256(ca.Leaf.Raw)

	msg := outMsg{from: "a@example.com", rcpt: "b@localhost", open: func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("Subject: hi\r\n\r\nhello\r\n")), nil
	}}
	ctx := context.Background()
	serve := func(c tls.Certificate) *tls.Config { return &tls.Config{Certificates: []tls.Certificate{c}} }
	// Offers STARTTLS, then fails every handshake (like a server that only speaks TLS 1.0).
	broken := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return nil, errors.New("no certificate for you")
	}}
	cases := []struct {
		name   string
		tc     *tls.Config
		need   tlsNeed
		ok     bool
		status string
	}{
		{"opportunistic, self-signed", serve(self), tlsNeed{}, true, "unverified"},
		{"verification required, self-signed", serve(self), tlsNeed{tls: true, pkix: true, reason: "MTA-STS"}, false, ""},
		{"DANE-EE match", serve(self), tlsNeed{tls: true, reason: "DANE", dane: []tlsaRecord{{3, 1, 1, spki[:]}}}, true, "verified (DANE)"},
		{"DANE-EE mismatch", serve(self), tlsNeed{tls: true, reason: "DANE", dane: []tlsaRecord{{3, 1, 1, make([]byte, 32)}}}, false, ""},
		{"DANE-TA match", serve(issued), tlsNeed{tls: true, reason: "DANE", dane: []tlsaRecord{{2, 0, 1, caHash[:]}}}, true, "verified (DANE)"},
		{"no STARTTLS, opportunistic", nil, tlsNeed{}, true, "no TLS"},
		{"no STARTTLS, required", nil, tlsNeed{tls: true, reason: "policy"}, false, ""},
		{"broken STARTTLS, opportunistic: falls back to plaintext", broken, tlsNeed{}, true, "no TLS"},
		{"broken STARTTLS, required: no fallback", broken, tlsNeed{tls: true, reason: "policy"}, false, ""},
	}
	for _, c := range cases {
		addr, sink := startSink(t, c.tc)
		res, err := app.smtpSend(ctx, addr, "localhost", nil, c.need, msg)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", c.name, err)
			continue
		}
		if c.ok && (len(sink.got) != 1 || !strings.Contains(res.String(), c.status)) {
			t.Errorf("%s: delivered %d, status %q", c.name, len(sink.got), res)
		}
		if !c.ok && len(sink.got) != 0 {
			t.Errorf("%s: message was sent anyway", c.name)
		}
		var perm permanentError
		if !c.ok && errors.As(err, &perm) {
			t.Errorf("%s: TLS failures must be retried, not bounced: %v", c.name, err)
		}
	}
}

func TestMTASTSPolicy(t *testing.T) {
	p, err := parseSTSPolicy("version: STSv1\r\nmode: enforce\nmx: mail.example.com\nmx: *.backup.example.com\nmax_age: 604800\n")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"mail.example.com": true, "MAIL.example.com.": true, "a.backup.example.com": true,
		"a.b.backup.example.com": false, "backup.example.com": false, "evil.example.com": false,
	} {
		if p.matches(host) != want {
			t.Errorf("matches(%s) = %v", host, !want)
		}
	}
	for _, bad := range []string{
		"version: STSv2\nmode: enforce\nmx: a.example\nmax_age: 1\n",
		"version: STSv1\nmode: strict\nmx: a.example\nmax_age: 1\n",
		"version: STSv1\nmode: enforce\nmax_age: 1\n",
		"version: STSv1\nmode: enforce\nmx: a.example\n",
	} {
		if _, err := parseSTSPolicy(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// Our own policy is published only on mta-sts.<our domain>.
	app := newTestApp(t)
	setupDomain(t, app)
	app.store.Set("hostname", "mail.example.com")
	app.store.Set("mta_sts_mode", "enforce")
	get := func(host string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://"+host+"/.well-known/mta-sts.txt", nil)
		w := httptest.NewRecorder()
		app.handleMTASTS(w, r)
		return w
	}
	w := get("mta-sts.example.com")
	if w.Code != 200 || w.Header().Get("Content-Type") != "text/plain" {
		t.Fatalf("policy: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	own, err := parseSTSPolicy(w.Body.String())
	if err != nil || own.Mode != "enforce" || !own.matches("mail.example.com") {
		t.Errorf("own policy %+v %v", own, err)
	}
	if get("mta-sts.other.example").Code != 404 {
		t.Error("policy served for a foreign domain")
	}
}

// ---------- web ----------

func TestTrustedProxyHeaders(t *testing.T) {
	app := newTestApp(t)
	app.cfg.TrustedProxies = parseCIDRList("10.0.0.1")
	req := func(remote, xff, proto string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote + ":1234"
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		if proto != "" {
			r.Header.Set("X-Forwarded-Proto", proto)
		}
		return r
	}
	// From the proxy: believe it, skipping the proxy's own address.
	if ip := app.clientIP(req("10.0.0.1", "198.51.100.7, 10.0.0.1", "https")); !ip.Equal(net.ParseIP("198.51.100.7")) {
		t.Errorf("behind proxy: %v", ip)
	}
	if !app.isHTTPS(req("10.0.0.1", "", "https")) {
		t.Error("X-Forwarded-Proto from the proxy ignored")
	}
	// From anyone else: the headers are forged.
	if ip := app.clientIP(req("203.0.113.5", "127.0.0.1", "")); !ip.Equal(net.ParseIP("203.0.113.5")) {
		t.Errorf("forged X-Forwarded-For believed: %v", ip)
	}
	if app.isHTTPS(req("203.0.113.5", "", "https")) {
		t.Error("forged X-Forwarded-Proto believed")
	}
}
