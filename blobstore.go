package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// BlobStore keeps message files. Blobs are immutable and named by the SHA-256 of their
// content, so a blob that exists is complete and identical deliveries share storage.
//
// Put must not return before the data is durable: the caller acknowledges mail to the
// sending server (250 OK) right after, and a lost blob would be lost mail.
type BlobStore interface {
	Name() string
	Put(ctx context.Context, id string, r io.Reader, size int64) error
	Open(ctx context.Context, id string) (io.ReadCloser, error)
	Exists(ctx context.Context, id string) (bool, error)
	Delete(ctx context.Context, id string) error
	// Walk lists every stored blob id; used for storage migration and orphan checks.
	Walk(ctx context.Context, fn func(id string) error) error
}

var errBlobNotFound = errors.New("blob not found")

func validBlobID(id string) bool {
	if len(id) != 64 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && strings.ToLower(id) == id
}

// ---------- local disk ----------

type localBlobs struct{ dir string }

func newLocalBlobs(dataDir string) (*localBlobs, error) {
	dir := filepath.Join(dataDir, "blobs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &localBlobs{dir: dir}, nil
}

func (l *localBlobs) Name() string { return "local" }

func (l *localBlobs) path(id string) string { return filepath.Join(l.dir, id[:2], id) }

func (l *localBlobs) Exists(_ context.Context, id string) (bool, error) {
	_, err := os.Stat(l.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (l *localBlobs) Open(_ context.Context, id string) (io.ReadCloser, error) {
	if !validBlobID(id) {
		return nil, errBlobNotFound
	}
	f, err := os.Open(l.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errBlobNotFound
	}
	return f, err
}

// Put writes to a temporary file, flushes it to disk, renames it into place and then
// flushes the directory, so that after a power cut the blob is either complete or absent.
func (l *localBlobs) Put(_ context.Context, id string, r io.Reader, size int64) error {
	p := l.path(id)
	dir := filepath.Dir(p)
	if err := mkdirDurable(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	n, err := io.Copy(tmp, r)
	if err != nil {
		return err
	}
	if size >= 0 && n != size {
		return fmt.Errorf("blob %s: wrote %d bytes, expected %d", id, n, size)
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return err
	}
	ok = true
	return syncDir(dir)
}

// link stores a spooled file by hard-linking it, which avoids copying large messages.
// It reports false when linking is not possible and the caller should copy instead.
func (l *localBlobs) link(id, src string) (bool, error) {
	p := l.path(id)
	dir := filepath.Dir(p)
	if err := mkdirDurable(dir); err != nil {
		return false, err
	}
	if err := os.Link(src, p); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return true, nil
		}
		return false, nil
	}
	os.Chmod(p, 0o600)
	return true, syncDir(dir)
}

func (l *localBlobs) Delete(_ context.Context, id string) error {
	err := os.Remove(l.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func (l *localBlobs) Walk(ctx context.Context, fn func(id string) error) error {
	return filepath.WalkDir(l.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() || !validBlobID(d.Name()) {
			return nil
		}
		return fn(d.Name())
	})
}

func mkdirDurable(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return syncDir(filepath.Dir(dir))
}

// syncDir flushes a directory entry change (create, rename) to disk.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) && !isNotSupported(err) {
		return err
	}
	return nil
}

func isNotSupported(err error) bool {
	// Some platforms (Windows) cannot fsync a directory; the rename is still atomic there.
	return strings.Contains(err.Error(), "not supported") || strings.Contains(err.Error(), "Access is denied")
}

// ---------- spooling ----------

// Spool is a message held in a temporary file while it is checked and filed. Holding
// incoming mail on disk instead of in memory keeps a burst of large messages from
// exhausting RAM.
type Spool struct {
	f    *os.File
	size int64
	sum  string // hex SHA-256 of the content
}

// spoolHasher computes the blob id while the data is written.
type spoolHasher struct {
	f *os.File
	h hash.Hash
	n int64
}

func (w *spoolHasher) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	w.h.Write(p[:n])
	w.n += int64(n)
	return n, err
}

var errTooLarge = errors.New("message exceeds the size limit")

// NewSpool copies r into a temporary file. It fails with errTooLarge when more than
// limit bytes arrive (limit <= 0 means no limit).
func (s *Store) NewSpool(r io.Reader, limit int64) (*Spool, error) {
	f, err := os.CreateTemp(s.spoolDir, "in-*")
	if err != nil {
		return nil, err
	}
	w := &spoolHasher{f: f, h: sha256.New()}
	src := r
	if limit > 0 {
		src = io.LimitReader(r, limit+1)
	}
	_, err = io.Copy(w, src)
	if err == nil && limit > 0 && w.n > limit {
		err = errTooLarge
	}
	if err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	return &Spool{f: f, size: w.n, sum: hex.EncodeToString(w.h.Sum(nil))}, nil
}

// SpoolBytes spools a message built in memory (bounces, auto-replies, web compose).
func (s *Store) SpoolBytes(b []byte) (*Spool, error) {
	return s.NewSpool(bytes.NewReader(b), 0)
}

func (sp *Spool) Size() int64 { return sp.size }

// Reader returns an independent reader over the whole content.
func (sp *Spool) Reader() *io.SectionReader { return io.NewSectionReader(sp.f, 0, sp.size) }

// Bytes reads the content into memory. Only for callers that are bounded by size.
func (sp *Spool) Bytes() ([]byte, error) { return io.ReadAll(sp.Reader()) }

// Close removes the temporary file. Blobs stored from it are not affected.
func (sp *Spool) Close() error {
	if sp == nil || sp.f == nil {
		return nil
	}
	name := sp.f.Name()
	sp.f.Close()
	sp.f = nil
	return os.Remove(name)
}

// cleanSpool removes temporary files left behind by a crash.
func cleanSpool(dir string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "in-") {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}
