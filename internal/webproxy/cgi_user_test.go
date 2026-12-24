package webproxy

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"andey-proxy/internal/config"

	"github.com/go-chi/chi/v5"
)

func TestCGIRunAsValidation(t *testing.T) {
	rule := config.SubRule{Type: "cgi", RootDir: "/srv/cgi", CGIEntry: "x.sh", BasicAuth: true}
	for value, valid := range map[string]bool{"": true, "nobody": true, "root": false, "admin": false} {
		rule.CGIRunAs = value
		if err := rule.ValidateAdvanced(); (err == nil) != valid {
			t.Fatalf("%q: %v", value, err)
		}
	}
	if os.Geteuid() != 0 {
		if cred, err := cgiCredential(rule); cred != nil || err != nil {
			t.Fatal("非 root 服务不应尝试切换身份:", cred, err)
		}
	}
}

// 需要 root 才能切换身份；CI 以 sudo 单独运行此用例。
func TestCGIRunsAsNobody(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("需要 Linux root")
	}
	// t.TempDir 的上级目录只有 root 可进入：同时验证目录与入口是经描述符打开的。
	root := filepath.Join(t.TempDir(), "cgi")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nprintf 'Content-Type: text/plain\\r\\n\\r\\n'\nid -u; id -G; pwd >/dev/null && echo cwd-ok\ncat secret 2>/dev/null || echo denied\n"
	if err := os.WriteFile(filepath.Join(root, "x.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secret"), []byte("leaked"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(runAs string) string {
		_, _, u := serviceFixture(t, config.SubRule{ID: "r", Name: "r", Type: "cgi", Enabled: true, RootDir: root, CGIEntry: "x.sh", CGIRunAs: runAs, BasicAuth: true, AuthUser: "a", AuthPass: "p"})
		req, _ := http.NewRequest("GET", u, nil)
		req.SetBasicAuth("a", "p")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 {
			t.Fatalf("%d %s", res.StatusCode, body)
		}
		return string(body)
	}
	if got := strings.Fields(run("nobody")); len(got) != 4 || got[0] == "0" || got[1] == "0" || got[2] != "cwd-ok" || got[3] != "denied" {
		t.Fatal("CGI 未以低权限运行:", got)
	}
	if got := run(""); !strings.HasPrefix(got, "0\n") || !strings.Contains(got, "leaked") {
		t.Fatal("既有规则的运行身份不应改变:", got)
	}
}

func TestUnprivilegeCGIRules(t *testing.T) {
	cfg, svc := newTestService(t)
	cgi := func(id, runAs string) config.SubRule {
		return config.SubRule{ID: id, Name: id, Type: "cgi", Enabled: true, FrontendPath: "/" + id, RootDir: t.TempDir(), CGIEntry: "x.sh", CGIRunAs: runAs, BasicAuth: true, AuthUser: "a", AuthPass: "secret"}
	}
	addSite(cfg, config.Site{ID: "s1", Name: "s1", Enabled: true, Listen: freeRuleAPIAddr(t), Revision: 4, Rules: []config.SubRule{
		cgi("old", ""), cgi("safe", "nobody"),
		{ID: "r", Name: "r", Type: "redirect", Enabled: true, FrontendPath: "/r", RedirectURL: "https://example.com"},
	}})
	svc.Start()
	t.Cleanup(svc.Stop)
	router := chi.NewRouter()
	RegisterRoutes(router, cfg, svc)

	if res := callWebAPI(t, router, http.MethodPost, "/api/sites/s1/rules/cgi-unprivileged", "", "3"); res.Code != http.StatusConflict {
		t.Fatalf("过期版本应返回 409: %d %s", res.Code, res.Body)
	}
	res := callWebAPI(t, router, http.MethodPost, "/api/sites/s1/rules/cgi-unprivileged", "", "4")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"ruleIds":["old"]`) {
		t.Fatalf("%d %s", res.Code, res.Body)
	}
	cfg.RLock()
	defer cfg.RUnlock()
	rules := cfg.Sites[0].Rules
	if rules[0].CGIRunAs != "nobody" || rules[1].CGIRunAs != "nobody" || rules[2].CGIRunAs != "" {
		t.Fatalf("身份切换错误: %+v", rules)
	}
	if rules[0].AuthPass != "secret" || rules[0].Revision == 0 || rules[1].Revision != 0 {
		t.Fatalf("应保留密码且只更新已改规则的版本: %+v", rules)
	}
}
