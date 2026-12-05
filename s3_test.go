package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// The examples from the Amazon S3 documentation, "Signature Calculations for the
// Authorization Header: Transferring Payload in a Single Chunk".
func TestSigV4AWSExamples(t *testing.T) {
	s := &s3Blobs{cfg: S3Config{Region: "us-east-1", AccessKey: "AKIAIOSFODNN7EXAMPLE",
		SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
		now: func() time.Time { return time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC) }}
	sigOf := func(req *http.Request) string {
		auth := req.Header.Get("Authorization")
		return auth[strings.Index(auth, "Signature=")+len("Signature="):]
	}

	get, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	get.Header.Set("Range", "bytes=0-9")
	s.sign(get, emptySHA256)
	if got := sigOf(get); got != "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41" {
		t.Errorf("GET object signature = %s", got)
	}
	if !strings.Contains(get.Header.Get("Authorization"), "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,") {
		t.Errorf("signed headers: %s", get.Header.Get("Authorization"))
	}

	body := "Welcome to Amazon S3."
	sum := sha256.Sum256([]byte(body))
	put, _ := http.NewRequest("PUT", "https://examplebucket.s3.amazonaws.com/test$file.text", strings.NewReader(body))
	put.Header.Set("Date", "Fri, 24 May 2013 00:00:00 GMT")
	put.Header.Set("x-amz-storage-class", "REDUCED_REDUNDANCY")
	s.sign(put, hex.EncodeToString(sum[:]))
	if got := sigOf(put); got != "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd" {
		t.Errorf("PUT object signature = %s", got)
	}

	list, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", nil)
	s.sign(list, emptySHA256)
	if got := sigOf(list); got != "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7" {
		t.Errorf("list signature = %s", got)
	}
}

// fakeS3 is an in-memory bucket that checks the payload hash of every upload.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	fail    int // fail this many requests with 503 first
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail > 0 {
		f.fail--
		http.Error(w, "<Error><Code>SlowDown</Code></Error>", http.StatusServiceUnavailable)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=ak/") {
		http.Error(w, "unsigned", http.StatusForbidden)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/bucket/")
	switch r.Method {
	case "PUT":
		b, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != r.Header.Get("x-amz-content-sha256") {
			http.Error(w, "<Error><Code>XAmzContentSHA256Mismatch</Code></Error>", 400)
			return
		}
		f.objects[key] = b
	case "GET":
		if r.URL.Query().Get("list-type") == "2" {
			fmt.Fprint(w, "<ListBucketResult>")
			for k := range f.objects {
				fmt.Fprintf(w, "<Contents><Key>%s</Key></Contents>", k)
			}
			fmt.Fprint(w, "<IsTruncated>false</IsTruncated></ListBucketResult>")
			return
		}
		b, ok := f.objects[key]
		if !ok {
			http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", 404)
			return
		}
		w.Write(b)
	case "HEAD":
		if _, ok := f.objects[key]; !ok {
			w.WriteHeader(404)
		}
	case "DELETE":
		delete(f.objects, key)
		w.WriteHeader(204)
	}
}

func TestS3Blobs(t *testing.T) {
	fake := &fakeS3{objects: map[string][]byte{}, fail: 1}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	s, err := newS3Blobs(S3Config{Endpoint: srv.URL, Bucket: "bucket", Prefix: "mail/", AccessKey: "ak", SecretKey: "sk", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	data := []byte("Subject: hi\r\n\r\nhello")
	sum := sha256.Sum256(data)
	id := hex.EncodeToString(sum[:])
	if err := s.Put(ctx, id, bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatal(err)
	}
	if _, ok := fake.objects["mail/"+id[:2]+"/"+id]; !ok {
		t.Fatalf("object not stored under the expected key: %v", fake.objects)
	}
	if ok, err := s.Exists(ctx, id); !ok || err != nil {
		t.Errorf("Exists = %v, %v", ok, err)
	}
	rc, err := s.Open(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.Equal(got, data) {
		t.Errorf("read back %q", got)
	}
	var ids []string
	s.Walk(ctx, func(x string) error { ids = append(ids, x); return nil })
	if len(ids) != 1 || ids[0] != id {
		t.Errorf("Walk = %v", ids)
	}
	// A payload that does not match its id is refused by the server.
	if err := s.Put(ctx, id, strings.NewReader("tampered"), 8); err == nil {
		t.Error("mismatched payload accepted")
	}
	if err := s.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open(ctx, id); err != errBlobNotFound {
		t.Errorf("Open after delete: %v", err)
	}

	if _, err := newS3Blobs(S3Config{Endpoint: "http://s3.example.com", Bucket: "b", AccessKey: "a", SecretKey: "s"}); err == nil {
		t.Error("plain HTTP to a remote endpoint should be refused")
	}
}
