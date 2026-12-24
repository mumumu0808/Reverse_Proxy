//go:build linux || darwin

// Package diskspace 查询文件系统可用空间。
package diskspace

import "syscall"

// Free 返回 path 所在文件系统可供当前进程使用的字节数。
func Free(path string) (uint64, error) {
	var st syscall.Statfs_t
	err := syscall.Statfs(path, &st)
	return uint64(st.Bavail) * uint64(st.Bsize), err
}
