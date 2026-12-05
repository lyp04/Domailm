package imapserver

import (
	"fmt"
	"strings"

	"github.com/emersion/go-imap/v2"
	"github.com/lyp04/domailm/internal/imapserver/internal/imapwire"
)

// selectQResync is the QRESYNC parameter of SELECT/EXAMINE (RFC 7162 section
// 3.2.5).
type selectQResync struct {
	UIDValidity uint32
	ModSeq      uint64
	KnownUIDs   imap.UIDSet // nil means all UIDs
	// The optional sequence match data is only a hint for servers that keep
	// no expunge history; it is parsed and ignored.
}

func (c *Conn) handleSelect(tag string, dec *imapwire.Decoder, readOnly bool) error {
	var mailbox string
	if !dec.ExpectSP() || !dec.ExpectMailbox(&mailbox) {
		return dec.Err()
	}
	options := imap.SelectOptions{ReadOnly: readOnly}
	var qresync *selectQResync
	if dec.SP() {
		var err error
		if qresync, err = readSelectParams(dec, &options); err != nil {
			return err
		}
	}
	if !dec.ExpectCRLF() {
		return dec.Err()
	}

	if err := c.checkState(imap.ConnStateAuthenticated); err != nil {
		return err
	}
	if qresync != nil && !c.hasEnabled(imap.CapQResync) {
		return newClientBugError("QRESYNC must be enabled first")
	}
	if options.CondStore {
		if err := c.enableCondStore(); err != nil {
			return err
		}
	}

	if c.state == imap.ConnStateSelected {
		if err := c.session.Unselect(); err != nil {
			return err
		}
		c.state = imap.ConnStateAuthenticated
		err := c.writeStatusResp("", &imap.StatusResponse{
			Type: imap.StatusResponseTypeOK,
			Code: "CLOSED",
			Text: "Previous mailbox is now closed",
		})
		if err != nil {
			return err
		}
	}

	data, err := c.session.Select(mailbox, &options)
	if err != nil {
		return err
	}

	if err := c.writeExists(data.NumMessages); err != nil {
		return err
	}
	if !c.enabled.Has(imap.CapIMAP4rev2) && c.server.options.caps().Has(imap.CapIMAP4rev1) {
		if err := c.writeObsoleteRecent(data.NumRecent); err != nil {
			return err
		}
		if data.FirstUnseenSeqNum != 0 {
			if err := c.writeObsoleteUnseen(data.FirstUnseenSeqNum); err != nil {
				return err
			}
		}
	}
	if err := c.writeUIDValidity(data.UIDValidity); err != nil {
		return err
	}
	if err := c.writeUIDNext(data.UIDNext); err != nil {
		return err
	}
	if err := c.writeFlags(data.Flags); err != nil {
		return err
	}
	if err := c.writePermanentFlags(data.PermanentFlags); err != nil {
		return err
	}
	if c.server.options.caps().Has(imap.CapCondStore) {
		if data.HighestModSeq != 0 {
			err = c.writeHighestModSeq(data.HighestModSeq)
		} else if c.hasEnabled(imap.CapCondStore) {
			err = c.writeNoModSeq()
		}
		if err != nil {
			return err
		}
	}
	if data.List != nil {
		if err := c.writeList(data.List); err != nil {
			return err
		}
	}

	c.state = imap.ConnStateSelected
	c.readOnly = readOnly || data.ReadOnly
	// TODO: forbid write commands in read-only mode

	if qresync != nil && qresync.UIDValidity == data.UIDValidity && data.HighestModSeq != 0 {
		if err := c.resync(qresync); err != nil {
			return err
		}
	}

	var (
		cmdName string
		code    imap.ResponseCode
	)
	if readOnly {
		cmdName = "EXAMINE"
		code = "READ-ONLY"
	} else {
		cmdName = "SELECT"
		if data.ReadOnly {
			code = "READ-ONLY"
		} else {
			code = "READ-WRITE"
		}
	}
	return c.writeStatusResp(tag, &imap.StatusResponse{
		Type: imap.StatusResponseTypeOK,
		Code: code,
		Text: fmt.Sprintf("%v completed", cmdName),
	})
}

func (c *Conn) handleUnselect(dec *imapwire.Decoder, expunge bool) error {
	if !dec.ExpectCRLF() {
		return dec.Err()
	}

	if err := c.checkState(imap.ConnStateSelected); err != nil {
		return err
	}

	if expunge && !c.readOnly {
		w := &ExpungeWriter{}
		if err := c.session.Expunge(w, nil); err != nil {
			return err
		}
	}

	if err := c.session.Unselect(); err != nil {
		return err
	}

	c.state = imap.ConnStateAuthenticated
	return nil
}

func (c *Conn) writeExists(numMessages uint32) error {
	enc := newResponseEncoder(c)
	defer enc.end()
	return enc.Atom("*").SP().Number(numMessages).SP().Atom("EXISTS").CRLF()
}

func (c *Conn) writeObsoleteRecent(n uint32) error {
	enc := newResponseEncoder(c)
	defer enc.end()
	return enc.Atom("*").SP().Number(n).SP().Atom("RECENT").CRLF()
}

func (c *Conn) writeObsoleteUnseen(n uint32) error {
	enc := newResponseEncoder(c)
	defer enc.end()
	enc.Atom("*").SP().Atom("OK").SP()
	enc.Special('[').Atom("UNSEEN").SP().Number(n).Special(']')
	enc.SP().Text("First unseen message")
	return enc.CRLF()
}

func (c *Conn) writeUIDValidity(uidValidity uint32) error {
	enc := newResponseEncoder(c)
	defer enc.end()
	enc.Atom("*").SP().Atom("OK").SP()
	enc.Special('[').Atom("UIDVALIDITY").SP().Number(uidValidity).Special(']')
	enc.SP().Text("UIDs valid")
	return enc.CRLF()
}

func (c *Conn) writeUIDNext(uidNext imap.UID) error {
	enc := newResponseEncoder(c)
	defer enc.end()
	enc.Atom("*").SP().Atom("OK").SP()
	enc.Special('[').Atom("UIDNEXT").SP().UID(uidNext).Special(']')
	enc.SP().Text("Predicted next UID")
	return enc.CRLF()
}

func (c *Conn) writeFlags(flags []imap.Flag) error {
	enc := newResponseEncoder(c)
	defer enc.end()
	enc.Atom("*").SP().Atom("FLAGS").SP().List(len(flags), func(i int) {
		enc.Flag(flags[i])
	})
	return enc.CRLF()
}

func (c *Conn) writePermanentFlags(flags []imap.Flag) error {
	enc := newResponseEncoder(c)
	defer enc.end()
	enc.Atom("*").SP().Atom("OK").SP()
	enc.Special('[').Atom("PERMANENTFLAGS").SP().List(len(flags), func(i int) {
		enc.Flag(flags[i])
	}).Special(']')
	enc.SP().Text("Permanent flags")
	return enc.CRLF()
}

// resync reports what changed since the state the client knows (RFC 7162
// section 3.2.5.1): expunged messages as VANISHED (EARLIER), then FETCH
// responses for the messages changed since then.
func (c *Conn) resync(qresync *selectQResync) error {
	uids := qresync.KnownUIDs
	if uids == nil {
		uids.AddRange(1, 0) // 1:*
	}
	vanished, err := c.session.(SessionQResync).Vanished(uids, qresync.ModSeq)
	if err != nil {
		return err
	}
	if err := c.writeVanished(vanished, true); err != nil {
		return err
	}
	w := &FetchWriter{conn: c}
	return c.session.Fetch(w, uids, &imap.FetchOptions{
		UID:          true,
		Flags:        true,
		ModSeq:       true,
		ChangedSince: qresync.ModSeq,
	})
}

// readSelectParams reads the parenthesized SELECT/EXAMINE parameters:
// CONDSTORE and QRESYNC (RFC 7162).
func readSelectParams(dec *imapwire.Decoder, options *imap.SelectOptions) (*selectQResync, error) {
	var qresync *selectQResync
	err := dec.ExpectList(func() error {
		var name string
		if !dec.ExpectAtom(&name) {
			return dec.Err()
		}
		switch strings.ToUpper(name) {
		case "CONDSTORE":
			options.CondStore = true
		case "QRESYNC":
			options.CondStore = true
			if !dec.ExpectSP() {
				return dec.Err()
			}
			var err error
			qresync, err = readQResyncParam(dec)
			return err
		default:
			return newClientBugError("Unknown SELECT parameter")
		}
		return nil
	})
	return qresync, err
}

// readQResyncParam reads
//
//	"(" uidvalidity SP mod-sequence-value [SP known-uids] [SP seq-match-data] ")"
//	seq-match-data = "(" known-sequence-set SP known-uid-set ")"
func readQResyncParam(dec *imapwire.Decoder) (*selectQResync, error) {
	var q selectQResync
	if !dec.ExpectSpecial('(') || !dec.ExpectNumber(&q.UIDValidity) || !dec.ExpectSP() || !dec.ExpectModSeq(&q.ModSeq) {
		return nil, dec.Err()
	}
	if dec.SP() {
		seqMatch := dec.Special('(')
		if !seqMatch {
			if !dec.ExpectUIDSet(&q.KnownUIDs) {
				return nil, dec.Err()
			}
			seqMatch = dec.SP() && dec.ExpectSpecial('(')
		}
		if seqMatch {
			var (
				seqNums imap.NumSet
				uids    imap.UIDSet
			)
			if !dec.ExpectNumSet(imapwire.NumKindSeq, &seqNums) || !dec.ExpectSP() || !dec.ExpectUIDSet(&uids) || !dec.ExpectSpecial(')') {
				return nil, dec.Err()
			}
		}
	}
	if !dec.ExpectSpecial(')') {
		return nil, dec.Err()
	}
	if q.UIDValidity == 0 || q.ModSeq == 0 {
		return nil, newClientBugError("Invalid QRESYNC parameter")
	}
	return &q, nil
}

func (c *Conn) writeHighestModSeq(modSeq uint64) error {
	enc := newResponseEncoder(c)
	defer enc.end()
	enc.Atom("*").SP().Atom("OK").SP()
	enc.Special('[').Atom("HIGHESTMODSEQ").SP().ModSeq(modSeq).Special(']')
	enc.SP().Text("Highest")
	return enc.CRLF()
}

func (c *Conn) writeNoModSeq() error {
	enc := newResponseEncoder(c)
	defer enc.end()
	enc.Atom("*").SP().Atom("OK").SP()
	enc.Special('[').Atom("NOMODSEQ").Special(']')
	enc.SP().Text("Sorry, this mailbox format doesn't support modsequences")
	return enc.CRLF()
}
