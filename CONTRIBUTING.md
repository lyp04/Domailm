# Contributing to Domailm

Thanks for your interest! Bug reports, fixes, documentation and translations are all
welcome. This document says how to propose changes and what a change needs before it can
be merged.

For security issues, follow [SECURITY.md](SECURITY.md) instead of opening an issue.

## Before you start

- For anything larger than a small fix, open an issue first and describe the problem and
  the change you have in mind. Domailm deliberately stays small (one binary, one data
  directory, no external services required); features that need a separate daemon or a
  heavy dependency are unlikely to be accepted.
- One topic per pull request. Refactoring and behaviour changes go in separate commits.

## Development setup

```bash
go build ./...
./domailm -dev          # high ports, plain HTTP, data in ./data
go test -race ./...
```

Go 1.27 or newer. No C toolchain is needed (the SQLite driver is pure Go).

## Quality requirements

Every pull request must pass CI, which runs:

| Check | Command |
| --- | --- |
| Formatting | `gofmt -l .` prints nothing |
| Vet | `go vet ./...` |
| Static analysis | `staticcheck ./...` |
| Tests with the race detector | `go test -race ./...` |
| Known vulnerabilities in dependencies | `govulncheck ./...` |
| Module tidiness | `go mod tidy` leaves `go.mod` / `go.sum` unchanged |

Beyond the automated checks:

- **Tests.** A bug fix comes with a test that fails without it. A new feature comes with
  tests of its behaviour, including the failure paths. Tests must not need network access
  or external services; use `httptest`, a local listener, or a fake (see `fakeS3`,
  `startSink`).
- **Untrusted input.** Everything that arrives over SMTP, IMAP or HTTP is hostile. Bound
  sizes and counts, never hold a whole message in memory when you can stream it, and add a
  test with oversized or malformed input.
- **Durability.** Never acknowledge mail (SMTP `250`, IMAP `OK` for APPEND) before it is
  on disk: file written and fsynced, directory fsynced, database transaction committed.
- **Errors.** Return errors with context (`fmt.Errorf("doing x: %w", err)`); do not
  swallow them silently. In SMTP, distinguish permanent (5xx, the client did something
  wrong) from temporary (4xx, our own trouble) failures.
- **Logging.** Log in English, one line per event, without passwords, message bodies or
  full addresses of third parties beyond what an operator needs.
- **Dependencies.** Avoid new ones. If one is needed, explain why in the pull request;
  prefer well-maintained, pure-Go modules.
- **Web UI.** No inline scripts or styles (the CSP forbids them), no external resources,
  must work without JavaScript, keyboard-accessible, readable in light and dark mode and at
  375 px width. User-facing text is currently Chinese; keep wording consistent with the
  existing pages.
- **Documentation.** User-visible changes update `README.md` **and** `README.zh-CN.md`,
  and add a line to `CHANGELOG.md` under *Unreleased*.

## Database migrations

The schema is versioned with SQLite's `user_version`; migrations are the `migrations` list
in `migrate.go`. Operators upgrade by swapping the binary, so migrations must be safe on
databases you have never seen:

1. **Append only.** Never edit, reorder or remove a migration that has been released.
2. **Additive.** Add tables, columns (with a default) and indexes. Do not drop or rename
   columns that a previous release uses: an operator who rolls back restores the pre-upgrade
   backup, but must not be stuck with a schema the old binary cannot read in between.
3. **Fast.** A migration runs at start-up inside one transaction. Work proportional to the
   amount of mail (reading message files, re-indexing) belongs in a background job that the
   migration merely enables (see the search indexer and the `indexed` column).
4. **Tested.** Extend `TestUpgradeFromFirstRelease` (or add a test) so that a database from
   the previous release is migrated and its data checked.
5. **Documented.** Note the change and anything operators must know in `CHANGELOG.md`.

## Commit messages and pull requests

- Write the subject in the imperative (“Reject over-long lines permanently”), under 72
  characters, and explain *why* in the body when it is not obvious.
- Reference the issue the pull request addresses.
- Keep the pull request description up to date with what it actually does, including any
  manual testing you did.

## Code of conduct

Be kind and assume good faith. Harassment or personal attacks are not tolerated in
issues, pull requests or any other project space; maintainers may remove such content and
block those responsible.
