package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"
)

// runCommand runs a maintenance subcommand and returns the exit status.
func runCommand(name string, args []string) int {
	var err error
	switch name {
	case "serve":
		serve(args)
		return 0
	case "migrate":
		err = cmdMigrate(args)
	case "backup":
		err = cmdBackup(args)
	case "storage":
		err = cmdStorage(args)
	case "ban":
		err = cmdBan(args)
	case "version":
		printVersion()
	case "help":
		fs := flag.NewFlagSet("domailm", flag.ContinueOnError)
		usage(fs)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q; run `domailm help`\n", name)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 2
		}
		fmt.Fprintln(os.Stderr, "domailm "+name+":", err)
		return 1
	}
	return 0
}

// cmdMigrate upgrades the schema without starting the server, so that an upgrade can be
// checked (and its backup taken) before the new version takes traffic.
func cmdMigrate(args []string) error {
	var cfg Config
	fs := flag.NewFlagSet("domailm migrate", flag.ContinueOnError)
	storageFlags(fs, &cfg)
	if err := fs.Parse(args); err != nil {
		return err
	}
	unlock, err := lockDataDir(cfg.DataDir)
	if err != nil {
		return err
	}
	defer unlock()
	loadS3Env(&cfg)
	blobs, err := blobStoreFor(cfg)
	if err != nil {
		return err
	}
	s, err := OpenStore(cfg.DataDir, blobs)
	if err != nil {
		return err
	}
	defer s.Close()
	fmt.Printf("database is at schema v%d\n", schemaVersion())
	return nil
}

// cmdBackup writes an archive of the data directory that can be restored by extracting
// it into an empty directory. It is safe to run while the server is running: the
// database is copied with VACUUM INTO, which sees one consistent state, and message
// files never change once written.
func cmdBackup(args []string) error {
	var cfg Config
	fl := flag.NewFlagSet("domailm backup", flag.ContinueOnError)
	storageFlags(fl, &cfg)
	out := fl.String("out", "", "archive to write (.tar, or .tar.gz to compress); - for standard output")
	noBlobs := fl.Bool("no-messages", false, "leave out local message files (when they are backed up separately, e.g. by filesystem snapshots)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	s, err := OpenStoreShared(cfg.DataDir)
	if err != nil {
		return err
	}
	defer s.Close()

	tmp, err := os.MkdirTemp(cfg.DataDir, "backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	snap := filepath.Join(tmp, "domailm.db")
	if err := backupDBTo(s.db, snap); err != nil {
		return fmt.Errorf("database snapshot: %w", err)
	}

	var w io.Writer = os.Stdout
	if *out != "-" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	var gz *gzip.Writer
	if strings.HasSuffix(*out, ".gz") || strings.HasSuffix(*out, ".tgz") {
		gz = gzip.NewWriter(w)
		w = gz
	}
	tw := tar.NewWriter(w)
	if err := tarFile(tw, snap, "domailm.db"); err != nil {
		return err
	}
	files := 1
	// Everything else in the data directory except what is rebuilt or temporary:
	// certificates, the local message store, the DKIM keys live in the database.
	err = filepath.WalkDir(cfg.DataDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(cfg.DataDir, path)
		if rel == "." {
			return nil
		}
		top := strings.Split(filepath.ToSlash(rel), "/")[0]
		switch {
		case top == "spool" || top == "backups" || strings.HasPrefix(top, "backup-") ||
			strings.HasPrefix(top, "domailm.db") || top == "domailm.lock":
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		case top == "blobs" && *noBlobs:
			return filepath.SkipDir
		case d.IsDir() || !d.Type().IsRegular():
			return nil
		}
		files++
		return tarFile(tw, path, filepath.ToSlash(rel))
	})
	if err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			return err
		}
	}
	if *out != "-" {
		if f, ok := w.(*os.File); ok {
			if err := f.Sync(); err != nil {
				return err
			}
		}
		fmt.Fprintf(os.Stderr, "wrote %s (%d files)\n", *out, files)
	}
	if s.Get("storage_backend") == "s3" {
		fmt.Fprintln(os.Stderr, "note: message files are in S3 and are not part of this archive; protect the bucket with versioning or replication")
	}
	return nil
}

func tarFile(tw *tar.Writer, path, name string) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // removed by the server meanwhile (an unreferenced message file)
		}
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	hdr, err := tar.FileInfoHeader(st, "")
	if err != nil {
		return err
	}
	hdr.Name = name
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

// cmdStorage moves message files between local disk and S3.
func cmdStorage(args []string) error {
	if len(args) == 0 || args[0] != "migrate" {
		return errors.New("usage: domailm storage migrate -to s3|local [-data DIR]")
	}
	var cfg Config
	fs := flag.NewFlagSet("domailm storage migrate", flag.ContinueOnError)
	storageFlags(fs, &cfg)
	to := fs.String("to", "", "where message files should live: s3 or local")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *to != "s3" && *to != "local" {
		return errors.New("-to must be s3 or local")
	}
	loadS3Env(&cfg)
	if !cfg.S3.Enabled() {
		return errors.New("set the DOMAILM_S3_* environment variables to the bucket to copy to or from")
	}
	if err := cfg.S3.Validate(); err != nil {
		return err
	}
	unlock, err := lockDataDir(cfg.DataDir)
	if err != nil {
		return err
	}
	defer unlock()
	s3, err := newS3Blobs(cfg.S3)
	if err != nil {
		return err
	}
	local, err := newLocalBlobs(cfg.DataDir)
	if err != nil {
		return err
	}
	// Open against the backend the database says it uses, which also migrates it.
	s, err := openStore(cfg.DataDir, nil)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := migrate(s.db, cfg.DataDir); err != nil {
		return err
	}
	current := s.GetDefault("storage_backend", "local")
	if current == *to {
		fmt.Printf("message files are already in %s storage\n", *to)
		return nil
	}
	var src, dst BlobStore = local, BlobStore(s3)
	if *to == "local" {
		src, dst = s3, local
	}
	s.blobs = src

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ids, err := s.referencedBlobs()
	if err != nil {
		return err
	}
	fmt.Printf("copying %d message files from %s to %s\n", len(ids), src.Name(), dst.Name())
	start := time.Now()
	var copied, present int
	for i, id := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		ok, err := dst.Exists(ctx, id)
		if err != nil {
			return err
		}
		if ok {
			present++
			continue
		}
		if err := copyBlob(ctx, s, src, dst, id); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		copied++
		if (i+1)%500 == 0 {
			fmt.Printf("  %d / %d\n", i+1, len(ids))
		}
	}
	if err := s.Set("storage_backend", *to); err != nil {
		return err
	}
	fmt.Printf("done in %s: %d copied, %d already there. Message files are now read from %s.\n",
		time.Since(start).Round(time.Second), copied, present, dst.Name())
	if *to == "s3" {
		fmt.Println("Start the server with the same DOMAILM_S3_* variables. The local copies in " +
			filepath.Join(cfg.DataDir, "blobs") + " are no longer used; delete them once you have checked the server works.")
	} else {
		fmt.Println("Start the server without the DOMAILM_S3_* variables. The objects in the bucket are no longer used.")
	}
	return nil
}

// copyBlob copies one message file, checking its content against its id on the way.
func copyBlob(ctx context.Context, s *Store, src, dst BlobStore, id string) error {
	r, err := src.Open(ctx, id)
	if err != nil {
		return err
	}
	defer r.Close()
	sp, err := s.NewSpool(r, 0)
	if err != nil {
		return err
	}
	defer sp.Close()
	if sp.sum != id {
		return fmt.Errorf("content does not match its checksum (corrupt file?)")
	}
	return dst.Put(ctx, id, sp.Reader(), sp.Size())
}

// referencedBlobs lists every message file the database points to.
func (s *Store) referencedBlobs() ([]string, error) {
	return s.blobsOf(`SELECT blob_id FROM messages UNION SELECT blob_id FROM outbound WHERE status='queued'`)
}

func cmdBan(args []string) error {
	var cfg Config
	fs := flag.NewFlagSet("domailm ban", flag.ContinueOnError)
	storageFlags(fs, &cfg)
	reason := fs.String("reason", "", "reason shown in the ban list (add only)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: domailm ban list | add ADDR [-reason TEXT] | del ADDR   [-data DIR]")
		fs.PrintDefaults()
	}
	if len(args) == 0 {
		fs.Usage()
		return flag.ErrHelp
	}
	verb, rest := args[0], args[1:]
	var addr string
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		addr, rest = rest[0], rest[1:]
	}
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if addr == "" && fs.NArg() > 0 {
		addr = fs.Arg(0)
	}
	s, err := OpenStoreShared(cfg.DataDir)
	if err != nil {
		return err
	}
	defer s.Close()
	g := newGuard(s)
	switch verb {
	case "list":
		bans, err := s.Bans()
		if err != nil {
			return err
		}
		if len(bans) == 0 {
			fmt.Println("no bans in force")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ADDRESS\tUNTIL\tTIMES\tREASON")
		for _, b := range bans {
			until := "manual (permanent)"
			if !b.Expires.IsZero() {
				until = b.Expires.Format("2006-01-02 15:04")
			}
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n", b.Key, until, b.Count, b.Reason)
		}
		return tw.Flush()
	case "add":
		if addr == "" {
			return errors.New("which address? e.g. domailm ban add 203.0.113.7")
		}
		if err := g.BanManual(addr, *reason); err != nil {
			return err
		}
		fmt.Println("banned; a running server picks this up within 30 seconds")
	case "del", "rm", "remove":
		if addr == "" {
			return errors.New("which address?")
		}
		if err := g.Unban(addr); err != nil {
			return err
		}
		fmt.Println("ban lifted; a running server picks this up within 30 seconds")
	default:
		fs.Usage()
		return flag.ErrHelp
	}
	return nil
}
