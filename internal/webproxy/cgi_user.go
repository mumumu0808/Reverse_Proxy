package webproxy

import (
	"errors"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"andey-proxy/internal/config"
)

// cgiCredential 返回 CGI 进程应切换到的身份。返回 nil 表示沿用服务身份：
// 规则未选择低权限账号，或服务本身就不是 root（此时无法也不需要切换）。
func cgiCredential(rule config.SubRule) (*syscall.Credential, error) {
	if rule.CGIRunAs == "" || os.Geteuid() != 0 {
		return nil, nil
	}
	uid, gid := uint64(65534), uint64(65534)
	if account, err := user.Lookup(rule.CGIRunAs); err == nil {
		var uidErr, gidErr error
		uid, uidErr = strconv.ParseUint(account.Uid, 10, 32)
		gid, gidErr = strconv.ParseUint(account.Gid, 10, 32)
		if uidErr != nil || gidErr != nil {
			return nil, errors.New("系统账号信息无效")
		}
	}
	if uid == 0 || gid == 0 {
		return nil, errors.New("低权限账号不能是 root")
	}
	// Groups 留空会清除 root 的附加组。
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, nil
}
