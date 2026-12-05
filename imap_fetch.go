package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"log"
	"math"
	"strings"

	"github.com/emersion/go-imap/v2"
	gomessage "github.com/emersion/go-message"
	"github.com/emersion/go-message/textproto"

	"github.com/lyp04/domailm/internal/imapserver"
)

// FETCH. Flags, sizes, dates and the UID come from the messages table, ENVELOPE and
// header sections from the header block cached in the database. The message file is
// opened only for BODYSTRUCTURE and body sections; BODY[], BODY[TEXT] and their
// <partial> forms are streamed from it without being loaded into memory.

var errIMAPUnreadable = imapNo(imap.ResponseCodeServerBug, "Some messages could not be read")

func (s *imapSession) Fetch(w *imapserver.FetchWriter, numSet imap.NumSet, options *imap.FetchOptions) error {
	idx, err := s.resolve(numSet)
	if err != nil {
		return err
	}
	needHeader := options.Envelope
	markSeen := false
	for _, sec := range options.BodySection {
		if len(sec.Part) == 0 && (sec.Specifier == imap.PartSpecifierHeader || sec.Specifier == imap.PartSpecifierText) {
			needHeader = true
		}
		markSeen = markSeen || !sec.Peek
	}
	for _, sec := range options.BinarySection {
		markSeen = markSeen || !sec.Peek
	}
	markSeen = markSeen && !s.readOnly
	condStore := s.enabled(imap.CapCondStore)

	var failed, seen bool
	err = s.load(idx, needHeader, func(i int, m *imapMsg) error {
		if options.ChangedSince != 0 && m.ModSeq <= options.ChangedSince {
			return nil
		}
		setSeen := markSeen && !m.HasFlag(string(imap.FlagSeen))
		if setSeen {
			if err := s.app.store.SetFlags(m.Message, append(append([]string{}, m.Flags...), string(imap.FlagSeen))); err != nil {
				return err
			}
			seen = true
		}
		err := s.fetchOne(w, i, m, options, setSeen, condStore)
		if errors.Is(err, errIMAPUnreadable) {
			failed = true
			return nil
		}
		return err
	})
	if seen {
		s.srv.Notify(s.mb.ID)
	}
	if err == nil && failed {
		err = errIMAPUnreadable
	}
	return err
}

// fetchBody is the content of one body section: bytes, or a stream of known size.
type fetchBody struct {
	data []byte
	r    io.ReadCloser
	size int64
}

func (b *fetchBody) close() {
	if b.r != nil {
		b.r.Close()
	}
}

func (b *fetchBody) len() int64 {
	if b.r != nil {
		return b.size
	}
	return int64(len(b.data))
}

func (b *fetchBody) writeTo(w io.Writer) error {
	if b.r == nil {
		_, err := w.Write(b.data)
		return err
	}
	n, err := io.CopyN(w, b.r, b.size)
	if err != nil && n < b.size {
		var we writeError
		if errors.As(err, &we) {
			return we.err
		}
		// The file is shorter than its recorded size. The literal must still have
		// the announced length, or the connection would fall out of step.
		log.Printf("imap: message file shorter than recorded (%d of %d bytes): %v", n, b.size, err)
		_, err = w.Write(bytes.Repeat([]byte{' '}, int(b.size-n)))
		return err
	}
	return nil
}

// writeError marks errors from the client connection, as opposed to the message file.
type writeError struct{ err error }

func (e writeError) Error() string { return e.err.Error() }

type markedWriter struct{ w io.Writer }

func (m markedWriter) Write(p []byte) (int, error) {
	n, err := m.w.Write(p)
	if err != nil {
		err = writeError{err}
	}
	return n, err
}

func (s *imapSession) fetchOne(w *imapserver.FetchWriter, i int, m *imapMsg, options *imap.FetchOptions, setSeen, condStore bool) error {
	// Everything that can fail is done before the response starts: a FETCH response
	// cannot be abandoned halfway.
	var env *imap.Envelope
	if options.Envelope {
		env = imapserver.ExtractEnvelope(parseHeaderBytes(s.header(m)))
	}
	var bs imap.BodyStructure
	if options.BodyStructure != nil {
		rc, err := s.app.store.OpenMessage(m.Message)
		if err != nil {
			log.Printf("imap: message %d: %v", m.ID, err)
			return errIMAPUnreadable
		}
		br := bufio.NewReaderSize(rc, 32<<10)
		h, _ := textproto.ReadHeader(br)
		bs = imapBodyStructure(h, br, 0)
		rc.Close()
	}
	bodies := make([]fetchBody, len(options.BodySection))
	defer func() {
		for i := range bodies {
			bodies[i].close()
		}
	}()
	for j, sec := range options.BodySection {
		b, err := s.bodySection(m, sec)
		if err != nil {
			log.Printf("imap: message %d: %v", m.ID, err)
			return errIMAPUnreadable
		}
		bodies[j] = b
	}
	binaries := make([][]byte, len(options.BinarySection))
	for j, sec := range options.BinarySection {
		err := s.withMessage(m, func(r io.Reader) { binaries[j] = imapserver.ExtractBinarySection(r, sec) })
		if err != nil {
			return err
		}
	}
	binarySizes := make([]uint32, len(options.BinarySectionSize))
	for j, sec := range options.BinarySectionSize {
		err := s.withMessage(m, func(r io.Reader) { binarySizes[j] = imapserver.ExtractBinarySectionSize(r, sec) })
		if err != nil {
			return err
		}
	}

	resp := w.CreateMessage(uint32(i + 1))
	if options.UID || setSeen {
		resp.WriteUID(imap.UID(m.UID))
	}
	writeFlags := options.Flags || setSeen
	if writeFlags {
		resp.WriteFlags(imapFlagList(m.Flags))
	}
	writeModSeq := options.ModSeq || (setSeen && condStore)
	if writeModSeq {
		resp.WriteModSeq(m.ModSeq)
	}
	if writeFlags && (writeModSeq || !condStore) {
		s.view[i].modSeq = max(s.view[i].modSeq, m.ModSeq)
	}
	if options.InternalDate {
		resp.WriteInternalDate(m.Date)
	}
	if options.RFC822Size {
		resp.WriteRFC822Size(m.Size)
	}
	if env != nil {
		resp.WriteEnvelope(env)
	}
	if bs != nil {
		resp.WriteBodyStructure(bs)
	}
	for j, sec := range options.BodySection {
		wc := resp.WriteBodySection(sec, bodies[j].len())
		if err := bodies[j].writeTo(markedWriter{wc}); err != nil {
			return err
		}
		if err := wc.Close(); err != nil {
			return err
		}
	}
	for j, sec := range options.BinarySection {
		wc := resp.WriteBinarySection(sec, int64(len(binaries[j])))
		if _, err := wc.Write(binaries[j]); err != nil {
			return err
		}
		if err := wc.Close(); err != nil {
			return err
		}
	}
	for j, sec := range options.BinarySectionSize {
		resp.WriteBinarySectionSize(sec, binarySizes[j])
	}
	return resp.Close()
}

// header returns the message's header block: from the database when it was cached,
// otherwise read from the file. nil if it cannot be read.
func (s *imapSession) header(m *imapMsg) []byte {
	if len(m.header) > 0 {
		return m.header
	}
	rc, err := s.app.store.OpenMessage(m.Message)
	if err != nil {
		log.Printf("imap: message %d: %v", m.ID, err)
		return nil
	}
	defer rc.Close()
	if _, hdr, _, err := readHeaderFrom(rc); err == nil {
		m.header = hdr
	}
	return m.header
}

// withMessage runs fn over the whole message (for sections that need MIME parsing).
func (s *imapSession) withMessage(m *imapMsg, fn func(r io.Reader)) error {
	rc, err := s.app.store.OpenMessage(m.Message)
	if err != nil {
		log.Printf("imap: message %d: %v", m.ID, err)
		return errIMAPUnreadable
	}
	defer rc.Close()
	fn(bufio.NewReaderSize(rc, 32<<10))
	return nil
}

func (s *imapSession) bodySection(m *imapMsg, sec *imap.FetchItemBodySection) (fetchBody, error) {
	if len(sec.Part) == 0 {
		switch sec.Specifier {
		case imap.PartSpecifierNone:
			return s.streamRange(m, 0, sec.Partial)
		case imap.PartSpecifierText:
			if hdr := s.header(m); hdr != nil {
				return s.streamRange(m, int64(len(hdr)), sec.Partial)
			}
		case imap.PartSpecifierHeader:
			if hdr := s.header(m); hdr != nil {
				if len(sec.HeaderFields) == 0 && len(sec.HeaderFieldsNot) == 0 {
					return fetchBody{data: sectionPartial(hdr, sec.Partial)}, nil
				}
				return fetchBody{data: imapserver.ExtractBodySection(bytes.NewReader(hdr), sec)}, nil
			}
		}
	}
	// A MIME part (or a header that could not be cached): parse the message. The
	// part is held in memory, as its size must be known before it is sent.
	var b fetchBody
	err := s.withMessage(m, func(r io.Reader) { b.data = imapserver.ExtractBodySection(r, sec) })
	return b, err
}

// streamRange opens the message from byte start (the start of the body for
// BODY[TEXT]) to its end, narrowed to a <partial> range.
func (s *imapSession) streamRange(m *imapMsg, start int64, partial *imap.SectionPartial) (fetchBody, error) {
	n := m.Size - start
	if partial != nil {
		if partial.Offset >= n {
			return fetchBody{}, nil
		}
		start += partial.Offset
		n -= partial.Offset
		if partial.Size >= 0 && partial.Size < n {
			n = partial.Size
		}
	}
	if n <= 0 {
		return fetchBody{}, nil
	}
	rc, err := s.app.store.OpenMessage(m.Message)
	if err != nil {
		return fetchBody{}, err
	}
	if start > 0 {
		if _, err := io.CopyN(io.Discard, rc, start); err != nil {
			rc.Close()
			return fetchBody{}, err
		}
	}
	return fetchBody{r: rc, size: n}, nil
}

func sectionPartial(b []byte, partial *imap.SectionPartial) []byte {
	if partial == nil {
		return b
	}
	if partial.Offset >= int64(len(b)) {
		return nil
	}
	b = b[partial.Offset:]
	if partial.Size >= 0 && partial.Size < int64(len(b)) {
		b = b[:partial.Size]
	}
	return b
}

// ---------- BODYSTRUCTURE ----------

// lineCounter counts the bytes and lines read through it.
type lineCounter struct {
	r            io.Reader
	bytes, lines int64
}

func (c *lineCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.bytes += int64(n)
	c.lines += int64(bytes.Count(p[:n], []byte{'\n'}))
	return n, err
}

const maxStructureDepth = 20

// imapBodyStructure describes a MIME entity like imapserver.ExtractBodyStructure, but
// streams leaf parts to measure them instead of reading them into memory.
func imapBodyStructure(h textproto.Header, r io.Reader, depth int) imap.BodyStructure {
	header := gomessage.Header{Header: h}
	mediaType, params, err := header.ContentType()
	if err != nil {
		mediaType, params = "text/plain", nil // RFC 2045 5.2
	}
	mediaType = strings.ToLower(mediaType)
	primary, sub, _ := strings.Cut(mediaType, "/")
	disposition := func() *imap.BodyStructureDisposition {
		d, p, _ := header.ContentDisposition()
		if d == "" {
			return nil
		}
		return &imap.BodyStructureDisposition{Value: d, Params: p}
	}
	var language []string
	if v := header.Get("Content-Language"); v != "" {
		for _, l := range strings.Split(v, ",") {
			language = append(language, strings.TrimSpace(l))
		}
	}

	if primary == "multipart" && params["boundary"] != "" && depth < maxStructureDepth {
		bs := &imap.BodyStructureMultiPart{Subtype: sub}
		mr := textproto.NewMultipartReader(r, params["boundary"])
		for len(bs.Children) < maxParts {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			bs.Children = append(bs.Children, imapBodyStructure(p.Header, p, depth+1))
		}
		if len(bs.Children) == 0 {
			// The grammar needs at least one part.
			bs.Children = append(bs.Children, &imap.BodyStructureSinglePart{Type: "text", Subtype: "plain",
				Text: &imap.BodyStructureText{}, Extended: &imap.BodyStructureSinglePartExt{}})
		}
		bs.Extended = &imap.BodyStructureMultiPartExt{Params: params, Disposition: disposition(), Language: language,
			Location: header.Get("Content-Location")}
		return bs
	}
	if primary == "multipart" || primary == "" || sub == "" {
		primary, sub = "text", "plain"
	}

	cr := &lineCounter{r: r}
	bs := &imap.BodyStructureSinglePart{Type: primary, Subtype: sub, Params: params,
		ID: header.Get("Content-Id"), Description: header.Get("Content-Description"),
		Encoding: header.Get("Content-Transfer-Encoding")}
	if (mediaType == "message/rfc822" || mediaType == "message/global") && depth < maxStructureDepth {
		br := bufio.NewReader(cr)
		ch, _ := textproto.ReadHeader(br)
		child := imapBodyStructure(ch, br, depth+1)
		io.Copy(io.Discard, br)
		bs.MessageRFC822 = &imap.BodyStructureMessageRFC822{Envelope: imapserver.ExtractEnvelope(ch), BodyStructure: child, NumLines: cr.lines}
	} else {
		io.Copy(io.Discard, cr)
	}
	bs.Size = uint32(min(cr.bytes, math.MaxUint32))
	if primary == "text" {
		bs.Text = &imap.BodyStructureText{NumLines: cr.lines}
	}
	bs.Extended = &imap.BodyStructureSinglePartExt{Disposition: disposition(), Language: language, Location: header.Get("Content-Location")}
	return bs
}
