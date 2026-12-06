# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/).
Database schema changes are noted with the schema version they introduce; the server
migrates automatically and keeps a backup (see *Upgrading* in the README).

## Unreleased

### Security and reliability
- Mail is fsynced to disk (file and directory) and the database runs with
  `synchronous=FULL` before `250 OK` is sent, so acknowledged mail survives a power cut.
- Versioned schema migrations with an automatic database backup before each upgrade, and
  refusal to open a database from a newer version. New `domailm migrate` command.
- Incoming mail is streamed to disk instead of memory; message size limit
  (`-max-message-mb`, default 50 MB), bounded header/text/MIME parsing, per-IP and global
  connection limits, deferral when the disk is nearly full, permanent rejection of
  over-long lines.
- Automatic, escalating IP bans for failed logins (web, IMAP, SMTP), address probing,
  relay attempts, spam runs and protocol abuse; IPv6 counted per /64; allowlist;
  `domailm ban` command; bans persist across restarts.
- Per-user sending rate limit (default 500 recipients per hour).
- Outbound delivery verifies certificates, honours MTA-STS and DANE, offers policies to
  require TLS or verified TLS, uses TLS 1.2+, and records the TLS status of every delivery.
  Relays are always verified; port 465 relays use implicit TLS. In opportunistic mode a
  failed STARTTLS handshake is retried without TLS instead of eventually bouncing.
- Publishing an MTA-STS policy for your own domains; DNS wizard shows MTA-STS and TLS-RPT
  records.
- `X-Forwarded-*` headers are only trusted from `-trusted-proxy` addresses (loopback by
  default).

### Spam filtering
- New layers before AI classification: DNS blocklists, forward-confirmed reverse DNS,
  HELO checks, sender blocklist, optional greylisting, header forgery heuristics,
  executable-attachment rejection and a configurable score. DMARC `p=reject` failures are
  refused during SMTP. New *Security* admin page.

### Storage
- One message file per message instead of per recipient; unreferenced files are removed
  after a grace period.
- Optional S3-compatible storage for message files, and `domailm storage migrate` to move
  between local disk and S3.
- `domailm backup` writes a consistent archive while the server runs. New *Storage* admin
  page.

### IMAP and search
- IMAP server moved from go-imap v1 to v2, with UIDPLUS, MOVE, IDLE, SPECIAL-USE,
  CONDSTORE and QRESYNC.
- Full-text search index (FTS5, trigram; works for CJK). IMAP SEARCH and the new web
  search never read message files. Existing mail is indexed in the background after the
  upgrade.

### Web UI
- Redesigned interface with dark mode and a mobile layout; mail list previews; search.
- The interface is available in English and Simplified Chinese. Each user chooses a
  language under *Settings*; until then, and on the sign-in and setup pages (which have
  their own language switch), the browser's language is used, falling back to English.
  The per-user setting is schema v5.

### Documentation
- English README with a Chinese translation, configuration reference, backup, upgrade,
  rollback and migration guides; SECURITY.md; CONTRIBUTING.md; CI.

Schema: v1 → v5.

## 0.1.0

First release.
