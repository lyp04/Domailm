package main

import (
	"bufio"
	"bytes"
	"errors"
	"html"
	"io"
	"mime"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/emersion/go-message/charset"
	gomail "github.com/emersion/go-message/mail"
	"github.com/emersion/go-message/textproto"
)

// Limits that keep a hostile or simply huge message from using unbounded memory or CPU.
const (
	maxHeaderBytes = 1 << 20   // header block; real mail stays far below
	maxTextBytes   = 2 << 20   // text kept per message for display and search
	maxIndexBody   = 512 << 10 // body text stored in the search index
	maxParts       = 500       // MIME parts walked per message
)

var errHeaderTooLarge = errors.New("message header too large")

var wordDecoder = &mime.WordDecoder{CharsetReader: charset.Reader}

func decodeHeader(v string) string {
	if d, err := wordDecoder.DecodeHeader(v); err == nil {
		return d
	}
	return v
}

func cleanMsgID(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, "<"); i >= 0 {
		if j := strings.Index(v[i:], ">"); j > 0 {
			return v[i+1 : i+j]
		}
	}
	return strings.Trim(v, "<> ")
}

// splitHeader reads the header block, up to and including the blank line that ends it,
// leaving br at the start of the body.
func splitHeader(br *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	lineStart := true
	for {
		chunk, err := br.ReadSlice('\n')
		buf.Write(chunk)
		if buf.Len() > maxHeaderBytes {
			return nil, errHeaderTooLarge
		}
		if lineStart && (bytes.Equal(chunk, []byte("\r\n")) || bytes.Equal(chunk, []byte("\n"))) {
			return buf.Bytes(), nil
		}
		switch {
		case err == nil:
			lineStart = true
		case errors.Is(err, bufio.ErrBufferFull):
			lineStart = false
		case errors.Is(err, io.EOF):
			return buf.Bytes(), nil // header only, no body
		default:
			return nil, err
		}
	}
}

func parseHeaderBytes(b []byte) textproto.Header {
	h, err := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(b)))
	if err != nil {
		return textproto.Header{}
	}
	return h
}

// readHeader parses the header of an in-memory message and returns it with the body.
func readHeader(raw []byte) (textproto.Header, []byte) {
	br := bufio.NewReader(bytes.NewReader(raw))
	hb, err := splitHeader(br)
	if err != nil {
		return textproto.Header{}, raw
	}
	return parseHeaderBytes(hb), raw[len(hb):]
}

// readHeaderFrom parses the header of a streamed message.
func readHeaderFrom(r io.Reader) (textproto.Header, []byte, *bufio.Reader, error) {
	br := bufio.NewReaderSize(r, 32<<10)
	hb, err := splitHeader(br)
	if err != nil {
		return textproto.Header{}, nil, nil, err
	}
	return parseHeaderBytes(hb), hb, br, nil
}

// HeaderMeta is what the database keeps about a message's header.
type HeaderMeta struct {
	FromName, FromAddr string
	Subject            string
	MessageID          string
	SentDate           time.Time
	ToAddrs            string
}

func headerMeta(h textproto.Header) HeaderMeta {
	var m HeaderMeta
	m.FromName, m.FromAddr = parseOneAddr(decodeHeader(h.Get("From")))
	m.Subject = decodeHeader(h.Get("Subject"))
	m.MessageID = cleanMsgID(h.Get("Message-Id"))
	if d, err := mail.ParseDate(h.Get("Date")); err == nil {
		m.SentDate = d
	}
	var to []string
	for _, k := range []string{"To", "Cc"} {
		if v := strings.TrimSpace(decodeHeader(h.Get(k))); v != "" {
			to = append(to, v)
		}
	}
	m.ToAddrs = strings.Join(to, ", ")
	return m
}

// searchHeaders is the header text the search index holds.
func searchHeaders(h textproto.Header) string {
	var b strings.Builder
	for _, k := range []string{"From", "To", "Cc", "Bcc", "Reply-To", "Subject"} {
		for _, v := range h.Values(k) {
			b.WriteString(decodeHeader(v))
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// ---------- content ----------

var (
	tagRe   = regexp.MustCompile(`(?s)<(script|style)[^>]*>.*?</(script|style)>|<[^>]+>`)
	spaceRe = regexp.MustCompile(`[ \t\r\f]+`)
	blankRe = regexp.MustCompile(`\n\s*\n+`)
)

func htmlToText(h string) string {
	t := html.UnescapeString(tagRe.ReplaceAllString(h, " "))
	t = spaceRe.ReplaceAllString(t, " ")
	return strings.TrimSpace(blankRe.ReplaceAllString(t, "\n"))
}

// MailContent is the readable content of a message. Attachments are described, not
// loaded: their bytes are streamed only when downloaded.
type MailContent struct {
	Text        string
	HTML        string
	Attachments []Attachment
	Truncated   bool // text was cut at maxTextBytes or the part limit was hit
}

type Attachment struct {
	Index       int
	Filename    string
	ContentType string
	Size        int64
}

type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

// walkParts calls fn for each leaf part of a message, stopping after maxParts.
func walkParts(r io.Reader, fn func(p *gomail.Part) error) error {
	mr, err := gomail.CreateReader(r)
	if err != nil && mr == nil {
		return err
	}
	defer mr.Close()
	for i := 0; i < maxParts; i++ {
		p, err := mr.NextPart()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if err := fn(p); err != nil {
			return err
		}
	}
	return nil
}

// readCapped reads at most budget bytes into a string and discards the rest.
func readCapped(r io.Reader, budget *int) (string, bool) {
	if *budget <= 0 {
		io.Copy(io.Discard, r)
		return "", true
	}
	b, _ := io.ReadAll(io.LimitReader(r, int64(*budget)))
	*budget -= len(b)
	n, _ := io.Copy(io.Discard, r)
	return string(b), n > 0
}

func parseContent(r io.Reader) MailContent {
	var c MailContent
	budget := maxTextBytes
	err := walkParts(r, func(p *gomail.Part) error {
		switch h := p.Header.(type) {
		case *gomail.InlineHeader:
			ct, _, _ := h.ContentType()
			switch {
			case ct == "text/html":
				s, cut := readCapped(p.Body, &budget)
				c.HTML += s
				c.Truncated = c.Truncated || cut
			case strings.HasPrefix(ct, "text/") || ct == "":
				s, cut := readCapped(p.Body, &budget)
				c.Text += s
				c.Truncated = c.Truncated || cut
			default:
				var cw countWriter
				io.Copy(&cw, p.Body)
				c.Attachments = append(c.Attachments, Attachment{Index: len(c.Attachments), Filename: "inline", ContentType: ct, Size: cw.n})
			}
		case *gomail.AttachmentHeader:
			name, _ := h.Filename()
			ct, _, _ := h.ContentType()
			if name == "" {
				name = "attachment"
			}
			var cw countWriter
			io.Copy(&cw, p.Body)
			c.Attachments = append(c.Attachments, Attachment{Index: len(c.Attachments), Filename: name, ContentType: ct, Size: cw.n})
		}
		return nil
	})
	if err != nil && c.Text == "" && c.HTML == "" {
		// Not parseable as MIME: show whatever follows the header.
		br := bufio.NewReader(r)
		splitHeader(br)
		b, _ := readCapped(br, &budget)
		c.Text = b
	}
	return c
}

var errFound = errors.New("found")

// copyAttachment streams the n-th attachment (in parseContent's numbering) to w.
func copyAttachment(r io.Reader, n int, w func(Attachment) io.Writer) (bool, error) {
	i := 0
	found := false
	err := walkParts(r, func(p *gomail.Part) error {
		var a Attachment
		switch h := p.Header.(type) {
		case *gomail.InlineHeader:
			ct, _, _ := h.ContentType()
			if ct == "" || strings.HasPrefix(ct, "text/") {
				return nil
			}
			a = Attachment{Filename: "inline", ContentType: ct}
		case *gomail.AttachmentHeader:
			name, _ := h.Filename()
			ct, _, _ := h.ContentType()
			if name == "" {
				name = "attachment"
			}
			a = Attachment{Filename: name, ContentType: ct}
		default:
			return nil
		}
		if i != n {
			i++
			return nil
		}
		a.Index = n
		found = true
		if _, err := io.Copy(w(a), p.Body); err != nil {
			return err
		}
		return errFound
	})
	if errors.Is(err, errFound) {
		err = nil
	}
	return found, err
}

func (c MailContent) PlainText() string {
	if strings.TrimSpace(c.Text) != "" {
		return c.Text
	}
	return htmlToText(c.HTML)
}

// buildIndex extracts what search needs from a whole message.
func buildIndex(h textproto.Header, full io.Reader) *IndexText {
	return indexFromContent(h, parseContent(full))
}

func indexFromContent(h textproto.Header, c MailContent) *IndexText {
	body := c.PlainText()
	if c.Text != "" && c.HTML != "" {
		// Both alternatives say the same thing; the plain one is enough.
		body = c.Text
	}
	for _, a := range c.Attachments {
		if a.Filename != "inline" {
			body += "\n" + a.Filename
		}
	}
	if len(body) > maxIndexBody {
		body = body[:maxIndexBody]
		for !utf8ValidEnd(body) {
			body = body[:len(body)-1]
		}
	}
	return &IndexText{Hdrs: searchHeaders(h), Body: body}
}

func utf8ValidEnd(s string) bool {
	if s == "" {
		return true
	}
	b := s[len(s)-1]
	if b < 0x80 {
		return true
	}
	// Walk back to the start byte of the last rune and check it is complete.
	i := len(s) - 1
	for i > 0 && s[i]&0xC0 == 0x80 {
		i--
	}
	need := 1
	switch c := s[i]; {
	case c&0xE0 == 0xC0:
		need = 2
	case c&0xF0 == 0xE0:
		need = 3
	case c&0xF8 == 0xF0:
		need = 4
	}
	return len(s)-i == need
}
