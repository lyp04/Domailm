package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// tlsManager supplies the certificate for every TLS listener (HTTPS, SMTP, IMAP).
// Order of preference: certificate files, Let's Encrypt (-autocert), self-signed.
type tlsManager struct {
	app        *App
	selfSigned *tls.Certificate
	acm        *autocert.Manager

	mu       sync.Mutex
	fileCert *tls.Certificate
	fileTime time.Time
	checked  time.Time
}

func newTLSManager(app *App) (*tlsManager, error) {
	t := &tlsManager{app: app}
	ss, err := selfSignedCert(app.Hostname())
	if err != nil {
		return nil, err
	}
	t.selfSigned = ss
	if app.cfg.TLSCert != "" {
		if _, err := t.loadFile(); err != nil {
			return nil, err
		}
	} else if app.cfg.Autocert {
		t.acm = &autocert.Manager{
			Prompt: autocert.AcceptTOS,
			Cache:  autocert.DirCache(filepath.Join(app.cfg.DataDir, "certs")),
			HostPolicy: func(_ context.Context, host string) error {
				if host == app.Hostname() {
					return nil
				}
				// mta-sts.<domain> serves our MTA-STS policy and needs its own certificate.
				if app.ownSTSMode() != "off" && app.isSTSHost(host) {
					return nil
				}
				return fmt.Errorf("host %q is not the configured mail hostname", host)
			},
		}
	}
	return t, nil
}

func selfSignedCert(host string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host, "localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// loadFile returns the certificate from disk, re-reading it when the file changes
// so that renewals by an external tool are picked up without a restart.
func (t *tlsManager) loadFile() (*tls.Certificate, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.fileCert != nil && time.Since(t.checked) < time.Minute {
		return t.fileCert, nil
	}
	t.checked = time.Now()
	st, err := os.Stat(t.app.cfg.TLSCert)
	if err != nil {
		return t.fileCert, err
	}
	if t.fileCert != nil && st.ModTime().Equal(t.fileTime) {
		return t.fileCert, nil
	}
	c, err := tls.LoadX509KeyPair(t.app.cfg.TLSCert, t.app.cfg.TLSKey)
	if err != nil {
		return t.fileCert, err
	}
	t.fileCert, t.fileTime = &c, st.ModTime()
	return t.fileCert, nil
}

func (t *tlsManager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if t.app.cfg.TLSCert != "" {
		if c, _ := t.loadFile(); c != nil {
			return c, nil
		}
	}
	if t.acm != nil {
		h := *hello
		if h.ServerName == "" {
			// Many mail servers send no SNI on STARTTLS.
			h.ServerName = t.app.Hostname()
		}
		if c, err := t.acm.GetCertificate(&h); err == nil {
			return c, nil
		}
	}
	return t.selfSigned, nil
}

func (t *tlsManager) Config() *tls.Config {
	return &tls.Config{GetCertificate: t.getCertificate, MinVersion: tls.VersionTLS12}
}

// HTTPSConfig additionally answers ACME TLS-ALPN challenges.
func (t *tlsManager) HTTPSConfig() *tls.Config {
	c := t.Config()
	c.NextProtos = []string{"h2", "http/1.1"}
	if t.acm != nil {
		c.NextProtos = append(c.NextProtos, acme.ALPNProto)
	}
	return c
}

// Status reports whether a certificate trusted by mail clients is in place for host.
func (t *tlsManager) Status(host string) (bool, string) {
	describe := func(c *tls.Certificate) (bool, string) {
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			return false, "证书无法解析：" + err.Error()
		}
		if err := leaf.VerifyHostname(host); err != nil {
			return false, fmt.Sprintf("证书不包含主机名 %s", host)
		}
		if time.Now().After(leaf.NotAfter) {
			return false, "证书已于 " + leaf.NotAfter.Format("2006-01-02") + " 过期"
		}
		return true, fmt.Sprintf("证书有效，签发者 %s，到期 %s", leaf.Issuer.CommonName, leaf.NotAfter.Format("2006-01-02"))
	}
	switch {
	case t.app.cfg.TLSCert != "":
		c, err := t.loadFile()
		if c == nil {
			return false, "证书文件读取失败：" + err.Error()
		}
		return describe(c)
	case t.acm != nil:
		data, err := t.acm.Cache.Get(context.Background(), host)
		if errors.Is(err, autocert.ErrCacheMiss) || err != nil {
			return false, "Let's Encrypt 证书尚未签发：主机名的 A 记录生效且 80/443 端口可从公网访问后，首次 TLS 连接时会自动申请"
		}
		_ = data
		c, err := t.acm.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
		if err != nil {
			return false, "证书获取失败：" + err.Error()
		}
		return describe(c)
	default:
		return false, "当前使用自签名证书，邮件客户端会报证书不受信任。启动时加 -autocert，或用 -tls-cert / -tls-key 指定证书"
	}
}
