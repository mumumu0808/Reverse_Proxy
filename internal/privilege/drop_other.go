//go:build !linux

// Package privilege 收紧主进程及其子进程的权限。
package privilege

// NoNewPrivileges 仅在 Linux 上有效。
func NoNewPrivileges() error { return nil }
