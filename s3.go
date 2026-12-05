package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// S3 (or any S3-compatible service: MinIO, Cloudflare R2, Backblaze B2, Wasabi, Ceph…)
// as an optional place to keep message files. The database, the spool and certificates
// always stay on local disk.
//
// Only four object operations are needed, so requests are signed here with AWS Signature
// Version 4 instead of pulling in an SDK.

type S3Config struct {
	Endpoint  string // e.g. https://s3.eu-central-1.amazonaws.com, https://<account>.r2.cloudflarestorage.com
	Region    string
	Bucket    string
	Prefix    string // key prefix inside the bucket, e.g. "domailm/"
	AccessKey string
	SecretKey string
	PathStyle bool // bucket in the path instead of the host name (MinIO and most self-hosted services)
}

func (c S3Config) Enabled() bool { return c.Bucket != "" }

func (c S3Config) Validate() error {
	var missing []string
	for name, v := range map[string]string{"endpoint": c.Endpoint, "bucket": c.Bucket, "access key": c.AccessKey, "secret key": c.SecretKey} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("S3 storage is missing: %s", strings.Join(missing, ", "))
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("S3 endpoint must be a URL like https://s3.example.com, got %q", c.Endpoint)
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) && os.Getenv("DOMAILM_S3_ALLOW_HTTP") != "1" {
		return errors.New("refusing to send mail to S3 over plain HTTP; use https, or set DOMAILM_S3_ALLOW_HTTP=1 for a trusted private network")
	}
	return nil
}

type s3Blobs struct {
	cfg    S3Config
	base   *url.URL
	client *http.Client
	now    func() time.Time
}

func newS3Blobs(cfg S3Config) (*s3Blobs, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	u, _ := url.Parse(strings.TrimRight(cfg.Endpoint, "/"))
	return &s3Blobs{cfg: cfg, base: u, now: time.Now, client: &http.Client{Timeout: 10 * time.Minute}}, nil
}

func (s *s3Blobs) Name() string { return "s3://" + s.cfg.Bucket + "/" + s.cfg.Prefix }

func (s *s3Blobs) key(id string) string { return s.cfg.Prefix + id[:2] + "/" + id }

// objectURL returns the URL of a key (or of the bucket when key is empty).
func (s *s3Blobs) objectURL(key string, query url.Values) *url.URL {
	u := *s.base
	if s.cfg.PathStyle {
		u.Path = strings.TrimRight(u.Path, "/") + "/" + s.cfg.Bucket + "/" + key
	} else {
		u.Host = s.cfg.Bucket + "." + u.Host
		u.Path = strings.TrimRight(u.Path, "/") + "/" + key
	}
	if query != nil {
		u.RawQuery = query.Encode()
	}
	return &u
}

const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func (s *s3Blobs) do(ctx context.Context, method, key string, query url.Values, body io.Reader, size int64, payloadHash string) (*http.Response, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			// Retrying needs a fresh body; only bodiless requests and seekable bodies can.
			if body != nil {
				sk, ok := body.(io.Seeker)
				if !ok {
					break
				}
				if _, err := sk.Seek(0, io.SeekStart); err != nil {
					break
				}
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, s.objectURL(key, query).String(), body)
		if err != nil {
			return nil, err
		}
		if body != nil {
			req.ContentLength = size
		}
		if payloadHash == "" {
			payloadHash = emptySHA256
		}
		s.sign(req, payloadHash)
		resp, err := s.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode >= 500 {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			lastErr = fmt.Errorf("S3 %s %s: HTTP %d: %s", method, key, resp.StatusCode, s3ErrorText(msg))
			continue
		}
		return resp, nil
	}
	return nil, lastErr
}

func s3ErrorText(body []byte) string {
	var e struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	if xml.Unmarshal(body, &e) == nil && e.Code != "" {
		return e.Code + ": " + e.Message
	}
	return strings.TrimSpace(string(body))
}

func s3Fail(op, key string, resp *http.Response) error {
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	return fmt.Errorf("S3 %s %s: HTTP %d: %s", op, key, resp.StatusCode, s3ErrorText(msg))
}

// Put uploads a blob. The blob id is the SHA-256 of the content, which is exactly the
// payload hash SigV4 wants, so S3 verifies the upload end to end.
func (s *s3Blobs) Put(ctx context.Context, id string, r io.Reader, size int64) error {
	key := s.key(id)
	resp, err := s.do(ctx, http.MethodPut, key, nil, r, size, id)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return s3Fail("PUT", key, resp)
	}
	resp.Body.Close()
	return nil
}

func (s *s3Blobs) Open(ctx context.Context, id string) (io.ReadCloser, error) {
	if !validBlobID(id) {
		return nil, errBlobNotFound
	}
	key := s.key(id)
	resp, err := s.do(ctx, http.MethodGet, key, nil, nil, 0, "")
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp.Body, nil
	case http.StatusNotFound:
		resp.Body.Close()
		return nil, errBlobNotFound
	}
	return nil, s3Fail("GET", key, resp)
}

func (s *s3Blobs) Exists(ctx context.Context, id string) (bool, error) {
	key := s.key(id)
	resp, err := s.do(ctx, http.MethodHead, key, nil, nil, 0, "")
	if err != nil {
		return false, err
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	}
	return false, fmt.Errorf("S3 HEAD %s: HTTP %d", key, resp.StatusCode)
}

func (s *s3Blobs) Delete(ctx context.Context, id string) error {
	key := s.key(id)
	resp, err := s.do(ctx, http.MethodDelete, key, nil, nil, 0, "")
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return s3Fail("DELETE", key, resp)
	}
	resp.Body.Close()
	return nil
}

func (s *s3Blobs) Walk(ctx context.Context, fn func(id string) error) error {
	token := ""
	for {
		q := url.Values{"list-type": {"2"}, "prefix": {s.cfg.Prefix}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		resp, err := s.do(ctx, http.MethodGet, "", q, nil, 0, "")
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return s3Fail("LIST", s.cfg.Prefix, resp)
		}
		var out struct {
			Contents []struct {
				Key string `xml:"Key"`
			} `xml:"Contents"`
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
		}
		err = xml.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&out)
		resp.Body.Close()
		if err != nil {
			return err
		}
		for _, c := range out.Contents {
			id := c.Key[strings.LastIndex(c.Key, "/")+1:]
			if validBlobID(id) {
				if err := fn(id); err != nil {
					return err
				}
			}
		}
		if !out.IsTruncated || out.NextContinuationToken == "" {
			return nil
		}
		token = out.NextContinuationToken
	}
}

// ---------- AWS Signature Version 4 ----------

// sign adds the SigV4 Authorization header. Every header already on the request is
// signed along with host, x-amz-date and x-amz-content-sha256.
func (s *s3Blobs) sign(req *http.Request, payloadHash string) {
	t := s.now().UTC()
	amzDate := t.Format("20060102T150405Z")
	day := t.Format("20060102")
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)

	headers := map[string]string{"host": req.URL.Host}
	for k, v := range req.Header {
		headers[strings.ToLower(k)] = strings.Join(strings.Fields(strings.Join(v, ",")), " ")
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + headers[k] + "\n")
	}
	signed := strings.Join(names, ";")

	canonical := strings.Join([]string{
		req.Method,
		s3EscapePath(req.URL.Path),
		s3CanonicalQuery(req.URL.Query()),
		canonHeaders.String(),
		signed,
		payloadHash,
	}, "\n")
	scope := day + "/" + s.cfg.Region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])

	key := hmacSHA256([]byte("AWS4"+s.cfg.SecretKey), day)
	key = hmacSHA256(key, s.cfg.Region)
	key = hmacSHA256(key, "s3")
	key = hmacSHA256(key, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(key, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+s.cfg.AccessKey+"/"+scope+
		",SignedHeaders="+signed+",Signature="+sig)
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// s3Escape percent-encodes everything except the RFC 3986 unreserved characters.
func s3Escape(s string, keepSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' || (keepSlash && c == '/') {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func s3EscapePath(p string) string {
	if p == "" {
		return "/"
	}
	return s3Escape(p, true)
}

func s3CanonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, s3Escape(k, false)+"="+s3Escape(v, false))
		}
	}
	return strings.Join(parts, "&")
}

func isLoopbackHost(h string) bool {
	return h == "localhost" || strings.HasPrefix(h, "127.") || h == "::1"
}
