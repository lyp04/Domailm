# imapserver

This is the IMAP server package of [go-imap](https://github.com/emersion/go-imap)
**v2.0.0-beta.9** (`github.com/emersion/go-imap/v2/imapserver`), copied here with
its upstream tests and patched to add CONDSTORE and QRESYNC (RFC 7162). go-imap is
MIT-licensed; its licence is in [LICENSE](LICENSE).

Upstream's private packages that the server needs (`internal`, `internal/imapwire`,
`internal/imapnum`, `internal/utf7`) are under `internal/imapserver/internal/`.
Imports were rewritten to point there. The public types still come from the
upstream root package `github.com/emersion/go-imap/v2`, which already describes
CONDSTORE and QRESYNC options and data. Only the server lacked support.

## Changes from upstream

- **session.go**: new `SessionQResync` interface (`Vanished(uids, modSeq)`). Its doc
  comment explains how the backend takes part in CONDSTORE through the existing
  methods. A new connection panics if the server advertises QRESYNC and the
  session does not implement the interface, as upstream does for its other
  optional session interfaces.
- **capability.go**: `CONDSTORE` and `QRESYNC` are advertised when the server
  options list them.
- **enable.go**: `ENABLE CONDSTORE` and `ENABLE QRESYNC` are accepted.
  `imap.CapSet.Has` already treats QRESYNC as implying CONDSTORE.
- **conn.go**:
  - `hasEnabled` and `enableCondStore` track the CONDSTORE-enabling commands.
  - `UpdateWriter.WriteMessageFlagsModSeq` adds MODSEQ to flag updates once
    CONDSTORE is enabled. `WriteMessageFlags` calls it.
  - `UpdateWriter.WriteVanished` reports expunges as `* VANISHED`.
  - STORE dispatch moved to `handleStore`.
- **select.go**:
  - SELECT and EXAMINE parameters `(CONDSTORE)` and `(QRESYNC (uidvalidity modseq [known-uids [seq-match-data]]))`
    are parsed. seq-match-data is parsed and ignored.
  - The responses include `[HIGHESTMODSEQ n]` or `[NOMODSEQ]`.
  - On a QRESYNC select with a matching UIDVALIDITY, the server writes
    `VANISHED (EARLIER)` and the changed messages' FETCH (UID FLAGS MODSEQ).
- **fetch.go**:
  - The `MODSEQ` fetch item is parsed.
  - The `(CHANGEDSINCE n [VANISHED])` modifier is parsed. `VANISHED` needs UID
    FETCH and QRESYNC.
  - Adds `FetchResponseWriter.WriteModSeq` and `FetchWriter.SetModified`.
- **store.go**: `(UNCHANGEDSINCE n)` is parsed. The tagged OK carries
  `[MODIFIED set]` for the messages the session reported with `SetModified`.
- **search.go**:
  - The `MODSEQ` search key is parsed, including the entry-name form, which is
    ignored.
  - SEARCH responses carry `(MODSEQ n)` and ESEARCH responses carry `MODSEQ n`.
  - New exported helper `SearchCriteriaHasModSeq`.
- **status.go, list.go**: STATUS item `HIGHESTMODSEQ` is supported, including in
  `LIST ... RETURN (STATUS (...))`.
- **expunge.go, move.go**: `ExpungeWriter.WriteVanished` and `MoveWriter.WriteVanished`.
- **message.go**: keyed struct literals for go-message types, so that `go vet` passes.
- **search.go, server.go**: staticcheck clean-ups. `strings.Title` is replaced by an
  equivalent ASCII helper; the deprecated `net.Error.Temporary` call in the accept loop is
  kept (it is how accept reports retryable errors) with a `//lint:ignore` comment.
  No change in behaviour.
- **condstore_test.go** (new): parser tests for the additions above.

To compare with upstream, copy `imapserver/` from the module cache at
`$(go env GOMODCACHE)/github.com/emersion/go-imap/v2@v2.0.0-beta.9`, rewrite its
imports the same way, and diff the two trees.
