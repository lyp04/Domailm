package imapserver

import (
	"bufio"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2"
	"github.com/lyp04/domailm/internal/imapserver/internal/imapwire"
)

// Parser tests for the CONDSTORE/QRESYNC (RFC 7162) syntax added to this copy
// of go-imap's server.

func newTestDecoder(s string) *imapwire.Decoder {
	return imapwire.NewDecoder(bufio.NewReader(strings.NewReader(s)), imapwire.ConnSideServer)
}

func TestReadSelectParams(t *testing.T) {
	tests := []struct {
		in        string
		condStore bool
		qresync   *selectQResync
		known     string
	}{
		{in: "(CONDSTORE)", condStore: true},
		{in: "(condstore)", condStore: true},
		{in: "(QRESYNC (67890007 20050715194045000))", condStore: true,
			qresync: &selectQResync{UIDValidity: 67890007, ModSeq: 20050715194045000}},
		{in: "(QRESYNC (67890007 20050715194045000 41,43:211,214:541))", condStore: true,
			qresync: &selectQResync{UIDValidity: 67890007, ModSeq: 20050715194045000}, known: "41,43:211,214:541"},
		// RFC 7162 section 3.2.5.2 example, with sequence match data.
		{in: "(QRESYNC (67890007 90060115194045000 1:29997 (5000,7500,9000,9990:9999 15000,22500,27000,29970,29973)))", condStore: true,
			qresync: &selectQResync{UIDValidity: 67890007, ModSeq: 90060115194045000}, known: "1:29997"},
		// Sequence match data without known UIDs.
		{in: "(QRESYNC (5 7 (1:3 10:12)))", condStore: true,
			qresync: &selectQResync{UIDValidity: 5, ModSeq: 7}},
	}
	for _, tc := range tests {
		dec := newTestDecoder(tc.in + "\r\n")
		var options imap.SelectOptions
		q, err := readSelectParams(dec, &options)
		if err != nil {
			t.Errorf("%s: %v", tc.in, err)
			continue
		}
		if !dec.ExpectCRLF() {
			t.Errorf("%s: trailing data: %v", tc.in, dec.Err())
		}
		if options.CondStore != tc.condStore {
			t.Errorf("%s: CondStore = %v", tc.in, options.CondStore)
		}
		if (q == nil) != (tc.qresync == nil) {
			t.Errorf("%s: qresync = %+v, want %+v", tc.in, q, tc.qresync)
			continue
		}
		if q == nil {
			continue
		}
		if q.UIDValidity != tc.qresync.UIDValidity || q.ModSeq != tc.qresync.ModSeq {
			t.Errorf("%s: got %+v", tc.in, q)
		}
		if got := q.KnownUIDs.String(); q.KnownUIDs == nil && tc.known != "" || q.KnownUIDs != nil && got != tc.known {
			t.Errorf("%s: known UIDs %q, want %q", tc.in, got, tc.known)
		}
	}

	for _, in := range []string{"(FOO)", "(QRESYNC (0 5))", "(QRESYNC (5))", "(QRESYNC 5 6)", "(QRESYNC (5 6 1:2 (1:2)))"} {
		var options imap.SelectOptions
		if _, err := readSelectParams(newTestDecoder(in+"\r\n"), &options); err == nil {
			t.Errorf("%s: no error", in)
		}
	}
}

func TestReadFetchModifiers(t *testing.T) {
	var options imap.FetchOptions
	vanished, err := readFetchModifiers(newTestDecoder("(CHANGEDSINCE 12345 VANISHED)\r\n"), &options)
	if err != nil || !vanished || options.ChangedSince != 12345 || !options.ModSeq {
		t.Errorf("got vanished=%v options=%+v err=%v", vanished, options, err)
	}

	options = imap.FetchOptions{}
	vanished, err = readFetchModifiers(newTestDecoder("(changedsince 7)\r\n"), &options)
	if err != nil || vanished || options.ChangedSince != 7 {
		t.Errorf("got vanished=%v options=%+v err=%v", vanished, options, err)
	}

	if _, err := readFetchModifiers(newTestDecoder("(PARTIAL 1:5)\r\n"), &options); err == nil {
		t.Error("unknown modifier accepted")
	}

	var writerOptions fetchWriterOptions
	options = imap.FetchOptions{}
	if err := handleFetchAtt(newTestDecoder(""), "MODSEQ", &options, &writerOptions); err != nil || !options.ModSeq {
		t.Errorf("MODSEQ item: %+v, %v", options, err)
	}
}

func TestReadStoreModifiers(t *testing.T) {
	var options imap.StoreOptions
	dec := newTestDecoder("(UNCHANGEDSINCE 320162338) +FLAGS.SILENT (\\Deleted)\r\n")
	ok, err := readStoreModifiers(dec, &options)
	if err != nil || !ok || options.UnchangedSince != 320162338 {
		t.Fatalf("got ok=%v options=%+v err=%v", ok, options, err)
	}
	var item string
	if !dec.ExpectSP() || !dec.ExpectAtom(&item) || item != "+FLAGS.SILENT" {
		t.Errorf("STORE item after the modifier: %q %v", item, dec.Err())
	}

	options = imap.StoreOptions{}
	ok, err = readStoreModifiers(newTestDecoder("FLAGS (\\Seen)\r\n"), &options)
	if err != nil || ok {
		t.Errorf("no modifier: ok=%v err=%v", ok, err)
	}

	if _, err := readStoreModifiers(newTestDecoder("(FOO 1)\r\n"), &options); err == nil {
		t.Error("unknown modifier accepted")
	}
}

func TestReadSearchKeyModSeq(t *testing.T) {
	var criteria imap.SearchCriteria
	if err := readSearchKey(&criteria, newTestDecoder("MODSEQ 620162338\r\n")); err != nil {
		t.Fatal(err)
	}
	if criteria.ModSeq == nil || criteria.ModSeq.ModSeq != 620162338 || criteria.ModSeq.MetadataName != "" {
		t.Errorf("got %+v", criteria.ModSeq)
	}

	criteria = imap.SearchCriteria{}
	if err := readSearchKey(&criteria, newTestDecoder(`MODSEQ "/flags/\\draft" all 620162338`+"\r\n")); err != nil {
		t.Fatal(err)
	}
	if m := criteria.ModSeq; m == nil || m.ModSeq != 620162338 || m.MetadataName != `/flags/\draft` || m.MetadataType != imap.SearchCriteriaMetadataAll {
		t.Errorf("got %+v", criteria.ModSeq)
	}

	criteria = imap.SearchCriteria{}
	if err := readSearchKey(&criteria, newTestDecoder(`MODSEQ "/flags/\\draft" bogus 5`+"\r\n")); err == nil {
		t.Error("bad entry type accepted")
	}

	criteria = imap.SearchCriteria{}
	dec := newTestDecoder("OR NOT MODSEQ 5 SEEN\r\n")
	if err := readSearchKey(&criteria, dec); err != nil {
		t.Fatal(err)
	}
	if criteria.ModSeq != nil || len(criteria.Or) != 1 || !SearchCriteriaHasModSeq(&criteria) {
		t.Errorf("nested MODSEQ: %+v", criteria)
	}
	if SearchCriteriaHasModSeq(&imap.SearchCriteria{Flag: []imap.Flag{imap.FlagSeen}}) {
		t.Error("SearchCriteriaHasModSeq without MODSEQ")
	}
}

func TestReadStatusItemHighestModSeq(t *testing.T) {
	var options imap.StatusOptions
	dec := newTestDecoder("(MESSAGES HIGHESTMODSEQ)\r\n")
	if err := dec.ExpectList(func() error { return readStatusItem(dec, &options) }); err != nil {
		t.Fatal(err)
	}
	if !options.NumMessages || !options.HighestModSeq {
		t.Errorf("got %+v", options)
	}
}
