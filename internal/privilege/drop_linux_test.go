package privilege

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// 在独立子进程中设置，避免影响同一测试进程的其他用例。
func TestNoNewPrivilegesIsInherited(t *testing.T) {
	if os.Getenv("ANDEY_NNP_HELPER") == "1" {
		if err := NoNewPrivileges(); err != nil {
			if strings.Contains(err.Error(), "not supported") {
				t.Skip(err)
			}
			t.Fatal(err)
		}
		out, err := exec.Command("grep", "NoNewPrivs", "/proc/self/status").Output()
		if err != nil || strings.TrimSpace(strings.TrimPrefix(string(out), "NoNewPrivs:")) != "1" {
			t.Fatalf("子进程未继承限制: %q %v", out, err)
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestNoNewPrivilegesIsInherited$", "-test.v")
	cmd.Env = append(os.Environ(), "ANDEY_NNP_HELPER=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v", out, err)
	}
}
