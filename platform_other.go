//go:build !unix

package main

// diskFree is not implemented on this platform; the free-space guard is skipped.
func diskFree(string) (uint64, bool) { return 0, false }

// lockDataDir is a no-op on this platform.
func lockDataDir(string) (func(), error) { return func() {}, nil }
