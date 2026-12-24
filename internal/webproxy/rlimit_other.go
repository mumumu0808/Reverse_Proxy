//go:build !unix

package webproxy

func openFileLimit() uint64 { return 0 }
