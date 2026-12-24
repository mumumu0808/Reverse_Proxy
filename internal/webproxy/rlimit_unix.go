//go:build unix

package webproxy

import "syscall"

// openFileLimit 返回当前进程的文件描述符软上限；未知时为 0。
func openFileLimit() uint64 {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		return 0
	}
	return uint64(limit.Cur)
}
