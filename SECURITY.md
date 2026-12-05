# Security policy

Domailm handles other people's mail and passwords and is exposed to the internet on
several ports. Security reports are taken seriously and handled before anything else.

## Supported versions

Only the latest release receives security fixes. Fixes are released as a new patch
version with an entry in [CHANGELOG.md](CHANGELOG.md); upgrading is a binary swap (see
*Upgrading* in the README).

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a vulnerability.**

Report it privately through GitHub: on the repository page, open the **Security** tab and
choose **Report a vulnerability** (GitHub private vulnerability reporting). Include:

- the affected version (`domailm version`) and how it is deployed (direct, behind a proxy,
  S3 storage…);
- a description of the issue and its impact;
- steps or a proof of concept to reproduce it;
- whether you want to be credited, and how.

What to expect:

| | |
| --- | --- |
| Acknowledgement | within 3 working days |
| First assessment (severity, affected versions) | within 7 days |
| Fix released | aimed at within 30 days for high and critical issues, sooner when actively exploited |
| Public advisory | when the fix is released, crediting the reporter unless they prefer otherwise |

Please give us a reasonable time to fix the issue before disclosing it. We will not take
legal action against good-faith research that respects this policy, avoids privacy
violations and service disruption, and does not access mail that is not yours.

## Scope

In scope: the domailm binary and everything in this repository, including the web UI,
SMTP, submission, IMAP, the outbound queue, storage, the command-line tools and the
default configuration.

Examples of what we want to hear about:

- authentication or authorisation bypass (reading another user's mail, sending as an
  address you do not own, admin actions as a normal user);
- open relay, or ways to make the server send mail on an attacker's behalf;
- injection (SQL, header/SMTP command injection, HTML/script injection in the web UI or
  in rendered mail);
- ways to defeat outbound TLS verification, MTA-STS or DANE;
- ways to crash the server, exhaust its memory or disk, or bypass size and rate limits
  with small input;
- loss of acknowledged mail;
- cryptographic weaknesses (DKIM, sessions, app passwords, certificates).

Out of scope: spam that gets through the filters (open an ordinary issue with the headers
instead), missing hardening headers without a demonstrated impact, vulnerabilities in
dependencies that are not reachable from Domailm (report those upstream), and attacks
that need root on the server or control of the administrator's DNS.

## Security design notes

For reviewers, the most security-relevant decisions:

- **Passwords**: account passwords are bcrypt-hashed and only used by the web UI; mail
  clients use per-device app passwords, stored hashed, revocable individually. IMAP and
  SMTP authentication are only accepted over TLS.
- **Abuse**: failed logins, address probing, relay attempts and rejected spam are counted
  per IP (per /64 for IPv6) and lead to escalating bans shared by all protocols; connection
  counts are limited per IP and in total; authenticated users have a sending rate limit.
- **Web UI**: session cookies are `HttpOnly`, `SameSite=Lax` and `Secure` over HTTPS;
  state-changing requests are protected against cross-site requests; HTML mail is rendered
  in a sandboxed iframe with a CSP that forbids scripts and all network loads (no
  tracking pixels); attachments are always served as downloads.
- **Proxies**: `X-Forwarded-For` / `X-Forwarded-Proto` are only believed from configured
  trusted proxies.
- **Outbound TLS**: certificates are always verified and the result is recorded;
  MTA-STS and DANE are enforced; relays must present a valid certificate.
- **Storage**: data files are created with mode 0600/0700; messages are fsynced before
  being acknowledged; S3 requests are signed with SigV4 and plain HTTP to remote endpoints
  is refused.
- **Parsing**: header blocks, extracted text and MIME parts are bounded, message size is
  enforced while receiving, and large mail is streamed rather than loaded into memory.
