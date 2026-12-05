package main

import (
	"errors"
	"sort"
	"strings"

	"github.com/emersion/go-imap/v2"

	"github.com/lyp04/domailm/internal/imapserver"
)

// IMAP commands that change messages: STORE, COPY, MOVE, EXPUNGE, APPEND.

// normalizeFlags removes duplicates (flags are case-insensitive) and \Recent, which
// only the server sets.
func normalizeFlags(flags []string) []string {
	out := make([]string, 0, len(flags))
	seen := map[string]bool{}
	for _, f := range flags {
		k := strings.ToLower(f)
		if f == "" || seen[k] || k == `\recent` {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

func applyFlags(cur []string, op imap.StoreFlagsOp, flags []imap.Flag) []string {
	given := make([]string, len(flags))
	for i, f := range flags {
		given[i] = string(f)
	}
	switch op {
	case imap.StoreFlagsSet:
		return normalizeFlags(given)
	case imap.StoreFlagsAdd:
		return normalizeFlags(append(append([]string{}, cur...), given...))
	default:
		drop := map[string]bool{}
		for _, f := range given {
			drop[strings.ToLower(f)] = true
		}
		out := []string{}
		for _, f := range cur {
			if !drop[strings.ToLower(f)] {
				out = append(out, f)
			}
		}
		return normalizeFlags(out)
	}
}

func sameFlags(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	set := map[string]bool{}
	for _, f := range a {
		set[strings.ToLower(f)] = true
	}
	for _, f := range b {
		if !set[strings.ToLower(f)] {
			return false
		}
	}
	return true
}

func (s *imapSession) Store(w *imapserver.FetchWriter, numSet imap.NumSet, flags *imap.StoreFlags, options *imap.StoreOptions) error {
	if s.readOnly {
		return errIMAPReadOnly
	}
	idx, err := s.resolve(numSet)
	if err != nil {
		return err
	}
	_, uidMode := numSet.(imap.UIDSet)
	condStore := s.enabled(imap.CapCondStore)
	var (
		modifiedUIDs imap.UIDSet // UNCHANGEDSINCE failures, for UID STORE
		modifiedSeqs imap.SeqSet // and for STORE
		changed      bool
	)
	err = s.load(idx, false, func(i int, m *imapMsg) error {
		failed := false
		newFlags := applyFlags(m.Flags, flags.Op, flags.Flags)
		if options.UnchangedSince != 0 && m.ModSeq > options.UnchangedSince {
			failed = true
		} else if !sameFlags(newFlags, m.Flags) {
			ok, err := s.app.store.SetFlagsIfUnchanged(m.Message, newFlags, options.UnchangedSince)
			if err != nil {
				return err
			}
			failed = !ok
			changed = changed || ok
		}
		if failed {
			modifiedUIDs.AddNum(imap.UID(m.UID))
			modifiedSeqs.AddNum(uint32(i + 1))
			return nil
		}
		s.view[i].modSeq = max(s.view[i].modSeq, m.ModSeq)
		// Under CONDSTORE the client learns the new mod-sequence even for .SILENT.
		if flags.Silent && !condStore {
			return nil
		}
		resp := w.CreateMessage(uint32(i + 1))
		if uidMode || condStore {
			resp.WriteUID(imap.UID(m.UID))
		}
		if !flags.Silent {
			resp.WriteFlags(imapFlagList(m.Flags))
		}
		if condStore {
			resp.WriteModSeq(m.ModSeq)
		}
		return resp.Close()
	})
	if len(modifiedUIDs) > 0 {
		if uidMode {
			w.SetModified(modifiedUIDs)
		} else {
			w.SetModified(modifiedSeqs)
		}
	}
	if changed {
		s.srv.Notify(s.mb.ID)
	}
	return err
}

func (s *imapSession) destination(name string) (*Mailbox, error) {
	mb, err := s.app.store.MailboxByName(s.user.ID, name)
	if err != nil {
		return nil, err
	}
	if mb == nil {
		return nil, imapNo(imap.ResponseCodeTryCreate, "No such mailbox")
	}
	return mb, nil
}

// selectedMessages loads the messages a set names, in UID order.
func (s *imapSession) selectedMessages(numSet imap.NumSet) ([]int, []*Message, error) {
	idx, err := s.resolve(numSet)
	if err != nil {
		return nil, nil, err
	}
	var pos []int
	var msgs []*Message
	err = s.load(idx, false, func(i int, m *imapMsg) error {
		pos = append(pos, i)
		msgs = append(msgs, m.Message)
		return nil
	})
	return pos, msgs, err
}

func copyData(dest *Mailbox, msgs []*Message, uids []uint32) *imap.CopyData {
	data := &imap.CopyData{UIDValidity: dest.UIDValidity}
	for i, m := range msgs {
		data.SourceUIDs.AddNum(imap.UID(m.UID))
		data.DestUIDs.AddNum(imap.UID(uids[i]))
	}
	return data
}

func (s *imapSession) Copy(numSet imap.NumSet, destName string) (*imap.CopyData, error) {
	dest, err := s.destination(destName)
	if err != nil {
		return nil, err
	}
	_, msgs, err := s.selectedMessages(numSet)
	if err != nil {
		return nil, err
	}
	if len(msgs) == 0 {
		return nil, nil
	}
	uids, err := s.app.store.imapCopy(msgs, dest, false)
	if errors.Is(err, errIMAPGone) {
		return nil, imapNo("EXPUNGEISSUED", "Some of the messages were expunged meanwhile")
	} else if err != nil {
		return nil, err
	}
	s.srv.Notify(dest.ID)
	return copyData(dest, msgs, uids), nil
}

func (s *imapSession) Move(w *imapserver.MoveWriter, numSet imap.NumSet, destName string) error {
	if s.readOnly {
		return errIMAPReadOnly
	}
	dest, err := s.destination(destName)
	if err != nil {
		return err
	}
	pos, msgs, err := s.selectedMessages(numSet)
	if err != nil {
		return err
	}
	if len(msgs) == 0 {
		return nil
	}
	uids, err := s.app.store.imapCopy(msgs, dest, true)
	if errors.Is(err, errIMAPGone) {
		return imapNo("EXPUNGEISSUED", "Some of the messages were expunged meanwhile")
	} else if err != nil {
		return err
	}
	s.srv.Notify(dest.ID)
	s.srv.Notify(s.mb.ID)
	if err := w.WriteCopyData(copyData(dest, msgs, uids)); err != nil {
		return err
	}
	for _, i := range pos {
		s.markGone(i)
	}
	return s.flushGone(w)
}

func (s *imapSession) Expunge(w *imapserver.ExpungeWriter, uids *imap.UIDSet) error {
	if s.readOnly {
		return errIMAPReadOnly
	}
	msgs, err := s.app.store.imapDeleted(s.mb.ID)
	if err != nil {
		return err
	}
	if uids != nil {
		// UID EXPUNGE: only these, with "*" being the highest UID the client knows.
		var keep []*Message
		top := imap.UID(s.maxUID())
		for _, m := range msgs {
			for _, r := range *uids {
				a, b := r.Start, r.Stop
				if a == 0 {
					a = top
				}
				if b == 0 {
					b = top
				}
				if a > b {
					a, b = b, a
				}
				if imap.UID(m.UID) >= a && imap.UID(m.UID) <= b {
					keep = append(keep, m)
					break
				}
			}
		}
		msgs = keep
	}
	if len(msgs) > 0 {
		if err := s.app.store.DeleteMessages(msgs); err != nil {
			return err
		}
		for _, m := range msgs {
			if i := s.index(m.UID); i >= 0 {
				s.markGone(i)
			}
		}
		s.srv.Notify(s.mb.ID)
	}
	return s.flushGone(w)
}

// largeAppend is the size above which APPEND leaves the message to the background
// indexer instead of extracting its text while the client waits.
const largeAppend = 10 << 20

func (s *imapSession) Append(mailbox string, r imap.LiteralReader, options *imap.AppendOptions) (*imap.AppendData, error) {
	mb, err := s.destination(mailbox)
	if err != nil {
		return nil, err
	}
	sp, err := s.app.store.NewSpool(r, s.app.cfg.MaxMessageBytes)
	if errors.Is(err, errTooLarge) {
		return nil, imapNo(imap.ResponseCodeTooBig, "Message too large")
	} else if err != nil {
		return nil, err
	}
	defer sp.Close()
	h, hdr, _, err := readHeaderFrom(sp.Reader())
	if errors.Is(err, errHeaderTooLarge) {
		return nil, imapNo(imap.ResponseCodeTooBig, "Message header too large")
	} else if err != nil {
		return nil, err
	}
	meta := headerMeta(h)
	var text *IndexText
	if sp.Size() <= largeAppend {
		text = indexFromContent(h, parseContent(sp.Reader()))
	}
	flags := make([]string, len(options.Flags))
	for i, f := range options.Flags {
		flags[i] = string(f)
	}
	m := &Message{Flags: normalizeFlags(flags), Date: options.Time, Size: sp.Size(),
		FromAddr: meta.FromAddr, FromName: meta.FromName, Subject: meta.Subject, MessageID: meta.MessageID,
		SentDate: meta.SentDate, ToAddrs: meta.ToAddrs}

	release := s.app.store.blobRef()
	m.BlobID, err = s.app.store.StoreSpool(sp)
	if err == nil {
		err = s.app.store.AddMessage(mb, NewMessage{Message: m, Header: hdr, Text: text})
	}
	release()
	if err != nil {
		return nil, err
	}
	s.srv.Notify(mb.ID)
	return &imap.AppendData{UID: imap.UID(m.UID), UIDValidity: mb.UIDValidity}, nil
}

// Vanished reports the UIDs among uids expunged after modSeq (QRESYNC). Messages still
// in this client's view are left out: they are reported as expunged in the normal way.
func (s *imapSession) Vanished(uids imap.UIDSet, modSeq uint64) (imap.UIDSet, error) {
	mb, err := s.app.store.MailboxByID(s.mb.ID)
	if err != nil || mb == nil {
		return nil, err
	}
	// Static, sorted ranges, "*" being the last UID assigned.
	top := imap.UID(mb.UIDNext - 1)
	var ranges []imap.UIDRange
	for _, r := range uids {
		a, b := r.Start, r.Stop
		if a == 0 {
			a = top
		}
		if b == 0 {
			b = top
		}
		if a > b {
			a, b = b, a
		}
		ranges = append(ranges, imap.UIDRange{Start: a, Stop: min(b, top)})
	}
	inRanges := func(u imap.UID) bool {
		for _, r := range ranges {
			if u >= r.Start && u <= r.Stop {
				return true
			}
		}
		return false
	}

	var out imap.UIDSet
	gone, complete, err := s.app.store.ExpungedSince(mb, modSeq)
	if err != nil {
		return nil, err
	}
	if complete {
		for _, u := range gone {
			if inRanges(imap.UID(u)) && s.index(u) < 0 {
				out.AddNum(imap.UID(u))
			}
		}
		return out, nil
	}
	// Tombstones older than modSeq were pruned: report every UID in the ranges that
	// does not exist any more, which RFC 7162 section 3.2.5.1 allows.
	exist, err := s.app.store.imapUIDs(mb.ID)
	if err != nil {
		return nil, err
	}
	for _, v := range s.view {
		exist = append(exist, v.uid)
	}
	sort.Slice(exist, func(i, j int) bool { return exist[i] < exist[j] })
	for _, r := range ranges {
		next := r.Start
		i := sort.Search(len(exist), func(i int) bool { return imap.UID(exist[i]) >= r.Start })
		for ; i < len(exist) && imap.UID(exist[i]) <= r.Stop; i++ {
			if u := imap.UID(exist[i]); u > next {
				out.AddRange(next, u-1)
				next = u + 1
			} else if u == next {
				next = u + 1
			}
		}
		if next <= r.Stop && next != 0 {
			out.AddRange(next, r.Stop)
		}
	}
	return out, nil
}
