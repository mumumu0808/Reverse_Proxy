// Package privilege 收紧主进程及其子进程的权限。
package privilege

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// NoNewPrivileges 禁止本进程和以后启动的所有子进程通过 setuid 程序或文件能力
// 获得更多权限。须在启动任何子进程之前调用；内核不支持时返回错误，不影响运行。
func NoNewPrivileges() error {
	_, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
