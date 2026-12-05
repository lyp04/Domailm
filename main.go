package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// version is set at build time: go build -ldflags "-X main.version=v1.2.3"
var version = "dev"

type Config struct {
	DataDir        string
	Dev            bool
	HTTPAddr       string
	HTTPSAddr      string
	SMTPAddr       string
	SubmissionAddr string
	SMTPSAddr      string
	IMAPAddr       string
	IMAPSAddr      string
	Autocert       bool
	TLSCert        string
	TLSKey         string

	MaxMessageBytes int64        // largest message accepted over SMTP, IMAP APPEND or the web
	TrustedProxies  []*net.IPNet // reverse proxies whose X-Forwarded-For / -Proto are believed
	S3              S3Config     // optional object storage for message files

	// Overrides used for testing; normally empty.
	DNSServers   string // DOMAILM_DNS
	Port25Probe  string // DOMAILM_PORT25_PROBE
	OutboundPort string // DOMAILM_OUTBOUND_PORT
}

type App struct {
	cfg       Config
	store     *Store
	tls       *tlsManager
	imap      *imapServer
	guard     *guard
	sendLimit sendLimiter
	oidc      oidcCache
	wake      chan struct{} // nudges the outbound queue
	mtaSTS    mtaSTSCache
}

// Hostname is the public name of this mail server (MX target, EHLO name, certificate name).
func (a *App) Hostname() string { return a.store.GetDefault("hostname", "localhost") }

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		os.Exit(runCommand(os.Args[1], os.Args[2:]))
	}
	serve(os.Args[1:])
}

// storageFlags reads the settings every command needs to find the mail: the data
// directory and, when message files live in S3, the bucket. S3 settings come from the
// environment so that the secret key never shows up in `ps`.
func storageFlags(fs *flag.FlagSet, cfg *Config) {
	fs.StringVar(&cfg.DataDir, "data", envOr("DOMAILM_DATA", "./data"), "data directory (database, spool, certificates, local message files) [DOMAILM_DATA]")
}

func loadS3Env(cfg *Config) {
	cfg.S3 = S3Config{
		Endpoint:  os.Getenv("DOMAILM_S3_ENDPOINT"),
		Region:    envOr("DOMAILM_S3_REGION", "us-east-1"),
		Bucket:    os.Getenv("DOMAILM_S3_BUCKET"),
		Prefix:    os.Getenv("DOMAILM_S3_PREFIX"),
		AccessKey: envOr("DOMAILM_S3_ACCESS_KEY", os.Getenv("AWS_ACCESS_KEY_ID")),
		SecretKey: envOr("DOMAILM_S3_SECRET_KEY", os.Getenv("AWS_SECRET_ACCESS_KEY")),
		PathStyle: os.Getenv("DOMAILM_S3_PATH_STYLE") == "1" || os.Getenv("DOMAILM_S3_PATH_STYLE") == "true",
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// blobStoreFor returns the configured message-file store; nil means local disk.
func blobStoreFor(cfg Config) (BlobStore, error) {
	if !cfg.S3.Enabled() {
		return nil, nil
	}
	if err := cfg.S3.Validate(); err != nil {
		return nil, err
	}
	return newS3Blobs(cfg.S3)
}

func serve(args []string) {
	var cfg Config
	fs := flag.NewFlagSet("domailm", flag.ExitOnError)
	fs.Usage = func() { usage(fs) }
	storageFlags(fs, &cfg)
	fs.BoolVar(&cfg.Dev, "dev", false, "local development: high ports, plain HTTP, self-signed certificate")
	fs.StringVar(&cfg.HTTPAddr, "http", "", "HTTP address (default :80; dev 127.0.0.1:8080)")
	fs.StringVar(&cfg.HTTPSAddr, "https", "", "HTTPS address (default :443; \"off\" serves the web UI over plain HTTP, for use behind a reverse proxy)")
	fs.StringVar(&cfg.SMTPAddr, "smtp", "", "inbound SMTP address (default :25)")
	fs.StringVar(&cfg.SubmissionAddr, "submission", "", "submission (STARTTLS) address (default :587)")
	fs.StringVar(&cfg.SMTPSAddr, "smtps", "", "submission (implicit TLS) address (default :465)")
	fs.StringVar(&cfg.IMAPAddr, "imap", "", "IMAP (STARTTLS) address (default :143)")
	fs.StringVar(&cfg.IMAPSAddr, "imaps", "", "IMAP (implicit TLS) address (default :993)")
	fs.BoolVar(&cfg.Autocert, "autocert", false, "get certificates from Let's Encrypt (needs ports 80/443; using it means accepting their subscriber agreement)")
	fs.StringVar(&cfg.TLSCert, "tls-cert", "", "certificate file (PEM)")
	fs.StringVar(&cfg.TLSKey, "tls-key", "", "private key file (PEM)")
	maxMB := fs.Int("max-message-mb", envInt("DOMAILM_MAX_MESSAGE_MB", 50), "largest message accepted, in MiB [DOMAILM_MAX_MESSAGE_MB]")
	proxies := fs.String("trusted-proxy", os.Getenv("DOMAILM_TRUSTED_PROXY"), "comma-separated addresses/CIDRs of reverse proxies whose X-Forwarded-For and X-Forwarded-Proto are trusted (default: loopback only) [DOMAILM_TRUSTED_PROXY]")
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Parse(args)
	if *showVersion {
		printVersion()
		return
	}

	def := func(p *string, prod, dev string) {
		if *p == "" {
			*p = prod
			if cfg.Dev {
				*p = dev
			}
		}
	}
	def(&cfg.HTTPAddr, ":80", "127.0.0.1:8080")
	def(&cfg.HTTPSAddr, ":443", "off")
	def(&cfg.SMTPAddr, ":25", "127.0.0.1:2525")
	def(&cfg.SubmissionAddr, ":587", "127.0.0.1:5870")
	def(&cfg.SMTPSAddr, ":465", "127.0.0.1:4650")
	def(&cfg.IMAPAddr, ":143", "127.0.0.1:1430")
	def(&cfg.IMAPSAddr, ":993", "127.0.0.1:9930")
	if *maxMB < 1 {
		log.Fatalf("-max-message-mb must be at least 1")
	}
	cfg.MaxMessageBytes = int64(*maxMB) << 20
	if strings.TrimSpace(*proxies) == "" {
		// A proxy on the same machine (the usual nginx/Caddy setup) is trusted by default.
		*proxies = "127.0.0.0/8,::1/128"
	}
	cfg.TrustedProxies = parseCIDRList(*proxies)
	if len(cfg.TrustedProxies) == 0 {
		log.Fatalf("-trusted-proxy: no valid address in %q", *proxies)
	}
	loadS3Env(&cfg)
	cfg.DNSServers = os.Getenv("DOMAILM_DNS")
	cfg.Port25Probe = os.Getenv("DOMAILM_PORT25_PROBE")
	cfg.OutboundPort = envOr("DOMAILM_OUTBOUND_PORT", "25")

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		log.Fatalf("data directory: %v", err)
	}
	unlock, err := lockDataDir(cfg.DataDir)
	if err != nil {
		log.Fatal(err)
	}
	defer unlock()
	blobs, err := blobStoreFor(cfg)
	if err != nil {
		log.Fatalf("storage: %v", err)
	}
	store, err := OpenStore(cfg.DataDir, blobs)
	if err != nil {
		log.Fatalf("opening %s: %v", cfg.DataDir, err)
	}
	defer store.Close()
	app := newApp(cfg, store)
	app.tls, err = newTLSManager(app)
	if err != nil {
		log.Fatalf("TLS: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errc := make(chan error, 8)
	app.startSMTP(errc)
	app.startIMAP(errc)
	app.startWeb(errc)
	go app.runQueue(ctx)
	go app.housekeeping(ctx)
	go app.indexer(ctx)

	if store.CountUsers() == 0 {
		tok := store.Get("setup_token")
		if tok == "" {
			tok = randomToken(12)
			store.Set("setup_token", tok)
		}
		log.Printf("Not set up yet. Open the setup page: %s/setup?token=%s", app.localURL(), tok)
	}
	log.Printf("domailm %s: web %s, SMTP %s, submission %s / %s, IMAP %s / %s, message files: %s",
		version, cfg.HTTPAddr, cfg.SMTPAddr, cfg.SubmissionAddr, cfg.SMTPSAddr, cfg.IMAPAddr, cfg.IMAPSAddr, store.blobs.Name())

	select {
	case <-ctx.Done():
		log.Print("shutting down")
	case err := <-errc:
		log.Fatalf("listener failed: %v", err)
	}
}

func newApp(cfg Config, store *Store) *App {
	if cfg.MaxMessageBytes == 0 {
		cfg.MaxMessageBytes = 50 << 20
	}
	a := &App{cfg: cfg, store: store, guard: newGuard(store), wake: make(chan struct{}, 1)}
	a.imap = newIMAPServer(a)
	return a
}

func envInt(k string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return n
	}
	return def
}

// localURL is where the web UI can be reached from the machine itself.
func (a *App) localURL() string {
	if a.cfg.HTTPSAddr != "off" {
		_, port, _ := net.SplitHostPort(a.cfg.HTTPSAddr)
		if port == "443" {
			return "https://<server-ip-or-name>"
		}
		return "https://<server-ip-or-name>:" + port
	}
	host, port, _ := net.SplitHostPort(a.cfg.HTTPAddr)
	if host == "" {
		host = "<server-ip-or-name>"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func (a *App) housekeeping(ctx context.Context) {
	hourly := time.NewTicker(time.Hour)
	defer hourly.Stop()
	// Bans added from the command line reach the running server through the database.
	reload := time.NewTicker(30 * time.Second)
	defer reload.Stop()
	for {
		a.store.PurgeSessions()
		a.store.PurgeOutbound()
		a.store.PruneExpunged(90 * 24 * time.Hour)
		a.store.PruneBans()
		a.store.PruneGreylist()
		a.store.PruneMTASTS()
		if n, err := a.store.SweepBlobs(ctx); err != nil {
			log.Printf("blob sweep: %v", err)
		} else if n > 0 {
			log.Printf("removed %d unreferenced message files", n)
		}
	wait:
		select {
		case <-ctx.Done():
			return
		case <-reload.C:
			a.guard.reload()
			goto wait
		case <-hourly.C:
		}
	}
}

func printVersion() {
	fmt.Printf("domailm %s (database schema v%d)\n", version, schemaVersion())
}

func usage(fs *flag.FlagSet) {
	out := fs.Output()
	fmt.Fprintf(out, `domailm %s - a self-hosted mail server for a whole domain

Usage:
  domailm [flags]                      run the server
  domailm migrate [-data DIR]          upgrade the database schema, then exit
  domailm backup -out FILE [-data DIR] write a consistent backup archive (.tar or .tar.gz)
  domailm storage migrate -to s3|local copy message files to another storage backend
  domailm ban list|add|del [ADDR]      show, add or lift IP bans
  domailm version                      print the version

Server flags:
`, version)
	fs.PrintDefaults()
	fmt.Fprint(out, `
Message files can be kept in S3-compatible storage instead of the data directory by
setting DOMAILM_S3_ENDPOINT, DOMAILM_S3_BUCKET, DOMAILM_S3_ACCESS_KEY and
DOMAILM_S3_SECRET_KEY (optional: DOMAILM_S3_REGION, DOMAILM_S3_PREFIX,
DOMAILM_S3_PATH_STYLE=1). See README.md.
`)
}
