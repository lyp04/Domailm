package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
)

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

	// Overrides used for testing; normally empty.
	DNSServers   string // DOMAILM_DNS
	Port25Probe  string // DOMAILM_PORT25_PROBE
	OutboundPort string // DOMAILM_OUTBOUND_PORT
}

type App struct {
	cfg     Config
	store   *Store
	tls     *tlsManager
	imap    *imapBackend
	limiter *authLimiter
	oidc    oidcCache
	wake    chan struct{} // nudges the outbound queue
}

// Hostname is the public name of this mail server (MX target, EHLO name, certificate name).
func (a *App) Hostname() string { return a.store.GetDefault("hostname", "localhost") }

func main() {
	var cfg Config
	flag.StringVar(&cfg.DataDir, "data", "./data", "数据目录（数据库、邮件、证书）")
	flag.BoolVar(&cfg.Dev, "dev", false, "本地开发模式：使用高位端口、纯 HTTP、自签名证书")
	flag.StringVar(&cfg.HTTPAddr, "http", "", "HTTP 监听地址（默认 :80，开发模式 127.0.0.1:8080）")
	flag.StringVar(&cfg.HTTPSAddr, "https", "", "HTTPS 监听地址（默认 :443；填 off 表示只用 HTTP，适合放在反向代理后面）")
	flag.StringVar(&cfg.SMTPAddr, "smtp", "", "收信 SMTP 地址（默认 :25）")
	flag.StringVar(&cfg.SubmissionAddr, "submission", "", "发信 STARTTLS 地址（默认 :587）")
	flag.StringVar(&cfg.SMTPSAddr, "smtps", "", "发信 TLS 地址（默认 :465）")
	flag.StringVar(&cfg.IMAPAddr, "imap", "", "IMAP STARTTLS 地址（默认 :143）")
	flag.StringVar(&cfg.IMAPSAddr, "imaps", "", "IMAP TLS 地址（默认 :993）")
	flag.BoolVar(&cfg.Autocert, "autocert", false, "通过 Let's Encrypt 自动申请证书（需要 80/443 端口；使用即表示同意其订阅者协议）")
	flag.StringVar(&cfg.TLSCert, "tls-cert", "", "证书文件 (PEM)")
	flag.StringVar(&cfg.TLSKey, "tls-key", "", "私钥文件 (PEM)")
	flag.Parse()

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
	cfg.DNSServers = os.Getenv("DOMAILM_DNS")
	cfg.Port25Probe = os.Getenv("DOMAILM_PORT25_PROBE")
	cfg.OutboundPort = os.Getenv("DOMAILM_OUTBOUND_PORT")
	if cfg.OutboundPort == "" {
		cfg.OutboundPort = "25"
	}

	store, err := OpenStore(cfg.DataDir)
	if err != nil {
		log.Fatalf("打开数据目录失败: %v", err)
	}
	app := &App{cfg: cfg, store: store, limiter: newAuthLimiter(), wake: make(chan struct{}, 1)}
	app.tls, err = newTLSManager(app)
	if err != nil {
		log.Fatalf("TLS 初始化失败: %v", err)
	}
	app.imap = newIMAPBackend(app)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errc := make(chan error, 8)
	app.startSMTP(errc)
	app.startIMAP(errc)
	app.startWeb(errc)
	go app.runQueue(ctx)
	go app.housekeeping(ctx)

	if store.CountUsers() == 0 {
		tok := store.Get("setup_token")
		if tok == "" {
			tok = randomToken(12)
			store.Set("setup_token", tok)
		}
		log.Printf("尚未初始化。请打开设置向导：%s/setup?token=%s", app.localURL(), tok)
	}
	log.Printf("Domailm 已启动：web %s，SMTP %s，发信 %s / %s，IMAP %s / %s",
		cfg.HTTPAddr, cfg.SMTPAddr, cfg.SubmissionAddr, cfg.SMTPSAddr, cfg.IMAPAddr, cfg.IMAPSAddr)

	select {
	case <-ctx.Done():
		log.Print("正在退出")
	case err := <-errc:
		log.Fatalf("服务启动失败: %v", err)
	}
}

// localURL is where the web UI can be reached from the machine itself.
func (a *App) localURL() string {
	if a.cfg.HTTPSAddr != "off" {
		_, port, _ := net.SplitHostPort(a.cfg.HTTPSAddr)
		if port == "443" {
			return "https://<服务器IP或域名>"
		}
		return "https://<服务器IP或域名>:" + port
	}
	host, port, _ := net.SplitHostPort(a.cfg.HTTPAddr)
	if host == "" {
		host = "<服务器IP或域名>"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func (a *App) housekeeping(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		a.store.PurgeSessions()
		a.store.PurgeOutbound()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
