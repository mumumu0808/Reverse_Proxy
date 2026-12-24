package webproxy

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"andey-proxy/internal/config"
)

// 超时须连同脚本启动的子进程一起结束；子进程仍持有输出管道时，请求也必须按时返回。
func TestCGITimeoutKillsDescendants(t *testing.T) {
	root := t.TempDir()
	pidFile := filepath.Join(root, "child.pid")
	for _, tc := range []struct{ name, tail string }{
		{"脚本仍在运行", "wait\n"},
		{"脚本已退出但子进程占用输出", "exit 0\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := "#!/bin/sh\nsleep 20 &\necho $! > child.pid\n" + tc.tail
			if err := os.WriteFile(filepath.Join(root, "x.sh"), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(pidFile)
			_, _, u := serviceFixture(t, config.SubRule{ID: "r", Name: "r", Type: "cgi", Enabled: true, RootDir: root, CGIEntry: "x.sh", CGITimeoutSeconds: 1, BasicAuth: true, AuthUser: "a", AuthPass: "p"})
			req, _ := http.NewRequest("GET", u, nil)
			req.SetBasicAuth("a", "p")
			start := time.Now()
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			data, err := os.ReadFile(pidFile)
			if err != nil {
				t.Fatal(err)
			}
			pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
			if elapsed := time.Since(start); res.StatusCode != http.StatusGatewayTimeout || elapsed > 5*time.Second {
				t.Errorf("status=%d elapsed=%v", res.StatusCode, elapsed)
			}
			deadline := time.Now().Add(3 * time.Second)
			for syscall.Kill(pid, 0) == nil {
				if time.Now().After(deadline) {
					t.Fatal("超时后子进程仍在运行")
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}
