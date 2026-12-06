# Domailm

[![English](https://img.shields.io/badge/README-English-2f6feb?style=for-the-badge)](README.md)
[![简体中文](https://img.shields.io/badge/README-%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-d03b3b?style=for-the-badge)](README.zh-CN.md)
[![CI](https://github.com/lyp04/domailm/actions/workflows/ci.yml/badge.svg)](https://github.com/lyp04/domailm/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A self-hosted mail server for a whole domain in one Go binary. It receives mail for every
address of your domain (and optionally all subdomains), sends with DKIM, serves IMAP to
mail clients and has a web UI for reading, writing and administration. All state lives in
one data directory: a SQLite database plus message files, which can optionally be kept in
S3-compatible object storage.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/en-inbox-dark.webp">
    <img src="docs/screenshots/en-inbox-light.webp" alt="Domailm web mail: the inbox">
  </picture>
</p>

<details>
<summary>More screenshots</summary>
<br>
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/en-message-dark.webp">
    <img src="docs/screenshots/en-message-light.webp" alt="Domailm web mail: reading a message with an attachment">
  </picture>
</p>
</details>

<sub>Screenshots show sample data. The web UI follows the light or dark system theme and works on phones; it is available in English and Simplified Chinese.</sub>

- [Features](#features)
- [Quick start](#quick-start)
- [Running in production](#running-in-production)
- [Configuration](#configuration)
- [Storage and durability](#storage-and-durability)
- [Spam filtering and abuse protection](#spam-filtering-and-abuse-protection)
- [Outbound mail security](#outbound-mail-security)
- [IMAP](#imap)
- [Backup and restore](#backup-and-restore)
- [Upgrading](#upgrading)
- [Migration guides](#migration-guides)
- [Command reference](#command-reference)
- [Development](#development)
- [Security](#security)

## Features

- **Catch-all for the domain.** Mail to any address of a domain (and, if you want, of all
  its subdomains) lands in the domain owner's inbox. No mailbox has to be created first.
- **Hand addresses to other people.** Route one address (`alice@example.com`) or a whole
  subdomain (`@team.example.com`) to another user, who sees only that mail and can only send
  as those addresses.
- **Reply from the address that was written to.** The web UI replies from the address the
  message was sent to; when a mail client replies from the account's default address, the
  server rewrites From to the original recipient address (matched by `In-Reply-To`).
- **Leak detection.** Give every company its own address (`bank@`, `shop@`…). The first
  sender to write to an address becomes its expected sender; mail from anyone else is
  flagged, and you can mark the address as leaked.
- **Layered spam filtering.** IP bans, DNS blocklists, reverse-DNS and HELO checks, sender
  blocklist, optional greylisting, SPF/DKIM/DMARC (with `p=reject` enforced during the SMTP
  conversation), header forgery heuristics, executable-attachment blocking, and AI
  classification on top. See [below](#spam-filtering-and-abuse-protection).
- **Automatic banning of attackers**, fail2ban-style but built in: password guessing,
  address probing, relay attempts and spam runs ban the source, with escalating durations.
- **Verified outbound TLS.** MTA-STS and DANE are honoured, certificates are always checked,
  and you choose what happens when a receiver cannot be verified.
- **AI classification** into personal / notification / newsletter / promotion / spam /
  phishing, with per-category folders and exceptions (Claude via the Anthropic API, or any
  OpenAI-compatible API).
- **IMAP4rev1 with CONDSTORE, QRESYNC, UIDPLUS, MOVE, IDLE and SPECIAL-USE**; search is
  answered from a full-text index (works for Chinese, Japanese and Korean too).
- **App passwords** for mail clients, revocable one by one; the web UI can use OIDC single
  sign-on (Keycloak, Authentik, Casdoor…).
- **DNS wizard** that lists every record the domain needs and checks which are in place.
- **Auto-replies** per domain, subdomain or address, with loop protection.
- **Web UI in English and Simplified Chinese.** Each user picks a language in Settings;
  until then, and on the sign-in page, the browser's language is used. Languages are
  plain message files in `locales/`, so adding one needs no code changes.

Not included (by design, for now): POP3, JMAP, Sieve filters, CalDAV/CardDAV, multiple
servers sharing one data directory.

## Quick start

Requires Go 1.27 or newer.

```bash
git clone https://github.com/lyp04/domailm.git
cd domailm
go build -o domailm .
./domailm -dev
```

`-dev` uses high ports (web 8080, SMTP 2525, submission 5870/4650, IMAP 1430/9930), plain
HTTP and a self-signed certificate, and keeps its data in `./data`. The log prints a setup
link with a one-time token; open it to create the administrator.

## Running in production

You need a server with:

- a public IPv4 address (IPv6 optional) whose **reverse DNS (PTR)** you can set; many
  providers do this in their control panel or by support ticket;
- **port 25 open in both directions.** Many cloud providers block outbound port 25 by
  default; ask them to lift it, or send through a [relay](#outbound-mail-security);
- a domain whose DNS you control.

```bash
sudo useradd --system --home /var/lib/domailm domailm
sudo install -m 0755 domailm /usr/local/bin/
```

`/etc/systemd/system/domailm.service`:

```ini
[Unit]
Description=Domailm mail server
After=network-online.target
Wants=network-online.target

[Service]
User=domailm
ExecStart=/usr/local/bin/domailm -data /var/lib/domailm -autocert
# Optional: S3 credentials and other settings, see "Configuration".
EnvironmentFile=-/etc/domailm.env
Restart=on-failure
StateDirectory=domailm
StateDirectoryMode=0700
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now domailm
journalctl -u domailm -f
```

| Port | Purpose |
| --- | --- |
| 25 | Mail from other servers |
| 587 / 465 | Mail clients sending (STARTTLS / implicit TLS) |
| 143 / 993 | Mail clients reading over IMAP (STARTTLS / implicit TLS) |
| 443 / 80 | Web UI; port 80 only answers ACME challenges and redirects |

Then:

1. Open the `/setup?token=…` link from the log (the certificate is self-signed until the
   DNS is in place, so the browser will warn once).
2. Create the administrator and enter your domain and the server's public IP.
3. Add the DNS records the DNS page lists and press *Re-check* until all are green.
4. Create an app password under *Settings* and set up your mail client
   (IMAP: `mail.example.com:993`, SMTP: `mail.example.com:465`, user name = your user name).

### Certificates

- `-autocert` gets and renews certificates from Let's Encrypt (needs ports 80 and 443;
  using it means accepting the Let's Encrypt subscriber agreement). The certificate is
  requested on the first TLS connection after the host name resolves to the server.
- `-tls-cert` / `-tls-key` use certificate files; they are re-read when they change, so an
  external ACME client can renew them without a restart.
- Without either, a self-signed certificate is used, which is only good for testing.

### Behind a reverse proxy

```bash
domailm -data /var/lib/domailm -https off -http 127.0.0.1:8080 -tls-cert … -tls-key …
```

The proxy must pass `X-Forwarded-For` and `X-Forwarded-Proto`. These headers are only
believed from addresses listed in `-trusted-proxy` (default: loopback only), so a proxy on
another machine must be listed explicitly. The mail ports are still served by domailm
itself and need the certificate. Set the public web address under *System settings*.

## Configuration

Command-line flags (each can also be set through the environment variable shown):

| Flag | Default | |
| --- | --- | --- |
| `-data` | `./data` | Data directory [`DOMAILM_DATA`] |
| `-autocert` | off | Let's Encrypt certificates |
| `-tls-cert`, `-tls-key` | | Certificate files (PEM) |
| `-http`, `-https` | `:80`, `:443` | Web listeners; `-https off` for plain HTTP behind a proxy |
| `-smtp` | `:25` | Inbound SMTP |
| `-submission`, `-smtps` | `:587`, `:465` | Submission for mail clients |
| `-imap`, `-imaps` | `:143`, `:993` | IMAP |
| `-max-message-mb` | `50` | Largest message accepted (SMTP, IMAP APPEND, web) [`DOMAILM_MAX_MESSAGE_MB`] |
| `-trusted-proxy` | loopback | Reverse proxies whose `X-Forwarded-*` headers are trusted [`DOMAILM_TRUSTED_PROXY`] |
| `-dev` | off | Development mode (high ports, plain HTTP) |

Optional S3 storage is configured only through the environment, so that the secret never
appears in the process list; see [Storage](#optional-s3-compatible-object-storage).

Everything else is set in the web UI by an administrator and stored in the database:
domains, users, routes, auto-replies, AI classification, SSO, spam and ban settings
(*Security*), outbound TLS policy, MTA-STS publishing, relay and sending limits
(*System settings*).

## Storage and durability

```
data/
  domailm.db, domailm.db-wal   SQLite database: accounts, settings, message metadata, search index
  blobs/ab/abcdef…             message files, content-addressed (unless S3 is used)
  spool/                       messages being received; cleaned at start-up
  certs/                       Let's Encrypt certificates
  backups/                     database copies taken automatically before upgrades
```

- **Nothing acknowledged is lost on a power cut.** A message is written to a temporary
  file, `fsync`ed, renamed into place and the directory `fsync`ed; the database runs with
  `synchronous=FULL`. Only then does the server answer `250 OK`.
- **Large messages cannot exhaust memory.** Incoming mail is streamed to disk, never held
  in RAM; header, text and MIME-part sizes are capped while parsing; the message size limit
  is enforced during transfer; connections are limited per address and in total; when the
  data directory has less than 512 MB free, mail is deferred with a temporary error (the
  sender retries) instead of being accepted and lost.
- **One file per message, not per recipient.** A message to ten local users is stored
  once; per-recipient trace headers live in the database. Files are deleted, after a grace
  period, once nothing refers to them.
- **Schema migrations** are versioned and run automatically at start-up, each in its own
  transaction, after a copy of the database has been saved to `backups/`. A database
  written by a newer version is refused rather than damaged. See [Upgrading](#upgrading).

### Optional: S3-compatible object storage

S3 is **optional**. By default message files are stored in the data directory, and that
is the right choice for most installations. If you prefer to keep message files in object
storage (AWS S3, Cloudflare R2, Backblaze B2, Wasabi, MinIO, Ceph…), set:

| Variable | |
| --- | --- |
| `DOMAILM_S3_ENDPOINT` | e.g. `https://s3.eu-central-1.amazonaws.com`, `https://<account>.r2.cloudflarestorage.com` |
| `DOMAILM_S3_BUCKET` | bucket name (setting it enables S3) |
| `DOMAILM_S3_ACCESS_KEY`, `DOMAILM_S3_SECRET_KEY` | credentials (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` also work) |
| `DOMAILM_S3_REGION` | default `us-east-1` (R2: `auto`) |
| `DOMAILM_S3_PREFIX` | optional key prefix, e.g. `domailm/` |
| `DOMAILM_S3_PATH_STYLE` | `1` for MinIO and most self-hosted services |
| `DOMAILM_S3_ALLOW_HTTP` | `1` to allow plain HTTP to a non-local endpoint (trusted networks only) |

The database, the spool and certificates always stay on local disk. The bucket needs only
`GetObject`, `PutObject`, `DeleteObject` and `ListBucket` permissions. Domailm records
which backend holds the mail and refuses to start against the wrong one; switching is done
with [`domailm storage migrate`](#local-disk--s3).

## Spam filtering and abuse protection

Incoming mail passes these layers, cheapest first. A rejection happens during the SMTP
conversation, so the sending server tells its user, and no bounce goes to a forged
address.

| Layer | What it does | Default |
| --- | --- | --- |
| IP bans | Addresses banned for abuse are refused at connect | on |
| Connection limits | 10 simultaneous connections per IP on port 25, 500 total | on |
| DNS blocklists | `zen.spamhaus.org`, `bl.spamcop.net` | reject |
| Reverse DNS | Missing or mismatching forward-confirmed reverse DNS adds to the score; can reject | score |
| HELO | Bare IPs, non-FQDN names and our own name add to the score | on |
| Sender blocklist | Addresses or `@domains` you block are refused | empty |
| Greylisting | Unknown sender networks must retry after 5 minutes | off |
| SPF / DKIM / DMARC | DMARC `p=reject` failures are refused, `p=quarantine` failures go to Junk | on |
| Header heuristics | Display-name spoofing (`"paypal.com" <x@evil>`), unauthenticated mail claiming your own domain, missing Date/Message-ID, future dates, all-caps subjects… | on |
| Executable attachments | `.exe`, `.scr`, `.js`, `.vbs`, `.iso`… are refused | on |
| Score | ≥ 5 goes to Junk, ≥ 12 is refused | |
| AI classification | Category and phishing judgement for what is left | when configured |

Each delivered message records its score and the rules that fired; they are shown on the
message page and in the `X-Domailm-Spam` header. Thresholds and every layer can be changed
under *Security*.

**About Spamhaus:** Spamhaus refuses queries that arrive through large public resolvers
(1.1.1.1, 8.8.8.8…). Blocklist queries therefore go through the system resolver by default.
For reliable results run a local caching resolver (e.g. `unbound`) and point
`/etc/resolv.conf` at it. Failed blocklist lookups are shown on the *Security* page.

### Automatic bans

| Offence | Threshold | |
| --- | --- | --- |
| Failed logins (web, IMAP, SMTP) | 10 in 10 minutes | |
| Unknown local recipients (address probing) | 15 in an hour | |
| Relay attempts | 3 in an hour | |
| Messages rejected as spam | 5 in an hour | |
| Protocol abuse | 30 in 10 minutes | |

A ban lasts an hour; each repeat within 30 days lasts four times longer, up to 30 days.
IPv6 addresses are counted and banned per /64. Bans are stored in the database and survive
restarts. Add addresses that must never be banned (office networks, monitoring) to the
allowlist on the *Security* page. From a shell: `domailm ban list|add|del`.

Authenticated users are additionally limited to 500 recipients per hour (configurable), so
that a stolen app password cannot burn the server's IP reputation in an afternoon.

## Outbound mail security

When delivering directly to the recipient's MX, Domailm always uses STARTTLS when it is
offered (TLS 1.2 or newer) and always checks the certificate. What happens when the check
fails depends on what the receiving domain publishes:

| Receiving domain publishes | Certificate must be | Without TLS |
| --- | --- | --- |
| DANE TLSA records (DNSSEC-signed) | matched by the TLSA record | not sent |
| MTA-STS policy in `enforce` mode | valid for the MX host name (public CA) | not sent |
| MTA-STS `testing` / nothing | depends on the *outbound TLS policy* | depends on the policy |

The outbound TLS policy (*System settings*) is one of:

- **Opportunistic** (default): encrypt whenever possible, deliver even when the certificate
  cannot be verified or TLS is not offered. If a server offers STARTTLS but the handshake
  fails (typically an old server that only speaks TLS 1.0), the message is sent again
  without TLS. This matches what all large providers do and delivers everywhere.
- **Require TLS**: never send in plaintext.
- **Require verified TLS**: never send unless the certificate verifies. Most secure; a few
  badly configured servers will be unreachable.

A message that cannot be sent securely is retried for two days and then bounced to the
sender. The *Outbound queue* page shows, for every delivery, the TLS version and whether
and how the certificate was verified.

DANE relies on DNSSEC validation by the resolver. Domailm trusts the resolver's verdict
when it runs on the same machine, or when it is Cloudflare (1.1.1.1), Google (8.8.8.8) or
Quad9 (9.9.9.9), which are then queried over DNS-over-TLS. Other resolvers are not trusted
unless DANE is set to *always*.

**Relay.** If you send through a smarthost (*System settings → Relay*), its certificate is
always verified; port 465 uses implicit TLS, other ports require STARTTLS. Only a relay on
the same machine may be plaintext.

**Publishing your own MTA-STS policy** tells other servers to insist on TLS when sending to
you. Turn it on under *System settings* (start with *testing*), then add the `mta-sts` and
`_mta-sts` records the DNS page shows. The policy is served at
`https://mta-sts.<your domain>/.well-known/mta-sts.txt`; with `-autocert` the certificate
for that name is obtained automatically. The DNS page also suggests a TLS-RPT record so
that other providers report TLS problems to `postmaster@`.

## IMAP

The IMAP server is built on go-imap v2 and supports IMAP4rev1 plus UIDPLUS, MOVE, IDLE,
SPECIAL-USE, ENABLE, CONDSTORE, QRESYNC, APPENDLIMIT, ESEARCH, LIST-EXTENDED, LIST-STATUS,
STATUS=SIZE and NAMESPACE. With CONDSTORE/QRESYNC, clients such as Thunderbird, Apple Mail
and K-9/Thunderbird for Android resynchronise a large mailbox by asking only for what
changed since their last visit.

go-imap's server package does not implement CONDSTORE/QRESYNC yet, so a copy of it
(v2.0.0-beta.9, MIT licence) lives in `internal/imapserver` with that support added; its
README lists every change against upstream.

SEARCH never reads message files: headers and the text of each message are indexed when
it arrives (SQLite FTS5 with a trigram tokenizer, which also handles CJK text), and all
other criteria are answered from the database. After an upgrade from a version without the
index, existing mail is indexed in the background; the *Storage* page shows the progress.

Mail clients log in with an app password, never with the account password, and only over
TLS.

## Backup and restore

```bash
domailm backup -data /var/lib/domailm -out /backup/domailm-$(date +%F).tar.gz
```

This runs while the server is running. The archive contains a consistent snapshot of the
database (taken with `VACUUM INTO`), the message files (unless S3 is used) and the
certificates. Use `-no-messages` if the message files are backed up another way, for
example by filesystem snapshots. Message files never change once written, so incremental
tools such as `restic` or `rsync` work well on `blobs/`.

To restore, stop the server, extract the archive into an empty data directory and start
it:

```bash
sudo systemctl stop domailm
sudo -u domailm mkdir /var/lib/domailm.new
sudo -u domailm tar -xzf domailm-2026-12-01.tar.gz -C /var/lib/domailm.new
sudo mv /var/lib/domailm /var/lib/domailm.old && sudo mv /var/lib/domailm.new /var/lib/domailm
sudo systemctl start domailm
```

With S3 storage, enable versioning (or replication) on the bucket; the archive holds the
database and certificates only.

The DKIM keys live in the database, so a restored or moved server keeps signing with the
same keys and no DNS change is needed.

## Upgrading

1. Read the release notes in [CHANGELOG.md](CHANGELOG.md).
2. Replace the binary and restart. If the database schema changed, the server first writes
   `backups/domailm-<time>-pre-v<N>.db`, then migrates; the log shows each step.

To check an upgrade before it takes traffic, run the migration on its own:

```bash
sudo systemctl stop domailm
sudo -u domailm domailm migrate -data /var/lib/domailm
sudo systemctl start domailm
```

**Rolling back.** Migrations only add to the schema, but an older binary refuses a newer
database. To go back: stop the server, put the old binary back, replace `domailm.db` with
the `pre-v<N>` copy from `backups/` (delete `domailm.db-wal` and `domailm.db-shm`), start
it. Mail received after the upgrade is lost from the database by doing so, so only roll back
if necessary, and soon.

### Upgrading from the first release

The first upgrade converts the database in place (seconds) and then indexes existing mail
for search in the background. Changes to be aware of:

- `X-Forwarded-For` / `X-Forwarded-Proto` are only trusted from `-trusted-proxy` addresses
  (loopback by default). If your reverse proxy runs on another machine, add its address.
- Failed-login throttling is replaced by bans that also apply to IMAP and SMTP.
- DMARC `p=reject` failures and messages scoring 12 or more are now refused during SMTP
  instead of being filed as junk.
- The default message size limit is 50 MB (`-max-message-mb`).

## Migration guides

### Moving Domailm to a new server

1. On the new server, install the same (or a newer) version of domailm.
2. Lower the TTL of the A/AAAA record of the mail host name to 300 seconds a day ahead.
3. On the old server: `systemctl stop domailm`, then copy the data directory
   (`rsync -aH /var/lib/domailm/ new:/var/lib/domailm/`). Copy `/etc/domailm.env` if you use
   one.
4. Start domailm on the new server and update the A/AAAA record (and *System settings →
   public IP*). Set the reverse DNS (PTR) of the new IP to the mail host name.
5. Other servers queue mail for days while your host name moves, so nothing is lost
   during the switch. Keep the old server stopped (not deleted) until mail flows.

### Migrating from another mail provider or server

Works the same from Gmail / Google Workspace, Microsoft 365, Fastmail, mailcow,
Mail-in-a-Box, Postfix + Dovecot or anything else that speaks IMAP.

1. **Prepare.** Set up Domailm on the new server and add the domain, but do not change MX
   yet. Add the SPF, DKIM and DMARC records the DNS page shows *in addition to* the existing
   ones (merge SPF: one record with both providers, e.g. `v=spf1 mx include:_spf.google.com -all`).
   Lower the MX record's TTL to 300 seconds.
2. **Create users and routes** in Domailm matching the old mailboxes and aliases, and
   create an app password for each user.
3. **Copy existing mail** with [imapsync](https://imapsync.lamiral.info/), for each mailbox:

   ```bash
   imapsync \
     --host1 imap.old-provider.example --user1 alice@example.com --password1 'old-password' \
     --host2 mail.example.com --user2 alice --password2 'domailm-app-password' \
     --ssl1 --ssl2 --automap --syncinternaldates
   ```

   `--automap` maps Sent/Drafts/Trash/Junk folders to their special-use counterparts.
   Gmail needs an app password and benefits from `--gmail1`. Run it once now (it can take
   hours for large mailboxes), and again after the switch to pick up stragglers; reruns
   only copy what is new.
4. **Switch MX** to the Domailm host name. Within the TTL, new mail starts arriving at
   Domailm. Keep the old account for a week: servers that cached the old MX still deliver
   there, and the second imapsync run collects that mail.
5. **Tighten.** Remove the old provider from SPF, set DMARC to `p=quarantine` or
   `p=reject` once reports look clean, and point mail clients at Domailm.

### Local disk ↔ S3

To move message files into object storage (or back):

```bash
sudo systemctl stop domailm
sudo -u domailm env $(cat /etc/domailm.env | xargs) domailm storage migrate -data /var/lib/domailm -to s3
sudo systemctl start domailm        # with the DOMAILM_S3_* variables set
```

Every file is copied and its checksum verified before the database is switched over. The
source copies are left in place; delete them once the server runs correctly. To move back,
run the same command with `-to local` and start the server without the S3 variables. The
command can be interrupted and run again; it skips files that are already there.

### Leaving Domailm

Your mail is yours: every message is stored byte-for-byte as received, and any IMAP tool
(imapsync, `mbsync`, Thunderbird's export) can copy it elsewhere. `domailm backup` produces
a plain tar archive with the SQLite database and the raw messages.

## Command reference

```
domailm [flags]                       run the server
domailm migrate [-data DIR]           upgrade the database schema and exit
domailm backup -out FILE [-data DIR]  write a backup archive (.tar or .tar.gz); safe while running
domailm storage migrate -to s3|local  move message files between local disk and S3
domailm ban list                      show bans in force
domailm ban add ADDR [-reason TEXT]   ban an address or IPv6 /64 until lifted
domailm ban del ADDR                  lift a ban
domailm version                       print the version and schema version
```

`migrate` and `storage migrate` need the server to be stopped (they lock the data
directory); `backup` and `ban` work while it runs, and the server picks up ban changes
within 30 seconds.

## Development

```bash
go build ./...
go vet ./...
go test -race ./...
```

`-dev` mode runs everything on high ports with plain HTTP. Contributions are welcome; please
read [CONTRIBUTING.md](CONTRIBUTING.md) first, which also describes the quality bar and the
rules for schema migrations.

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in
public issues.

## License

Domailm is released under the [MIT License](LICENSE). The vendored IMAP server in
`internal/imapserver` keeps its own MIT licence from go-imap.

---

<sub>The code and documentation of this project were written with the help of AI.</sub>
