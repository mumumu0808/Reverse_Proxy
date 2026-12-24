package logcenter

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"andey-proxy/internal/config"
	"github.com/go-chi/chi/v5"
)

func TestAccessLogMemoryOnly(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	RegisterRoutes(router, c, cfg)
	post := func(body string) {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/logs/settings", strings.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body)
		}
	}

	c.Add(Entry{Source: "webproxy", Message: "on-disk-one"})
	post(`{"accessMemoryOnly":true}`)
	if !c.AccessMemoryOnly() || !cfg.Settings.AccessLogMemoryOnly {
		t.Fatal("设置未生效或未保存")
	}
	c.Add(Entry{Source: "webproxy", Message: "memory-only"})
	c.Add(Entry{Source: "forward", Message: "system-entry"})
	// 仅内存的日志仍须能查询与导出。
	if got, _ := c.Query(Query{Type: TypeAccess}); len(got) != 2 {
		t.Fatalf("内存中的访问日志应可查询: %+v", got)
	}
	var exported bytes.Buffer
	if err := c.Export(&exported, Query{Type: TypeAccess}); err != nil || !strings.Contains(exported.String(), "memory-only") {
		t.Fatalf("内存中的访问日志应可导出: %v %s", err, &exported)
	}
	post(`{"accessMemoryOnly":false}`)
	c.Add(Entry{Source: "webproxy", Message: "on-disk-two"})
	accessPath, systemPath := c.access.path, c.system.path
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	access, _ := os.ReadFile(accessPath)
	if !strings.Contains(string(access), "on-disk-one") || !strings.Contains(string(access), "on-disk-two") {
		t.Fatalf("切换前后的落盘日志应保留: %s", access)
	}
	if strings.Contains(string(access), "memory-only") {
		t.Fatal("仅内存模式不应写入磁盘")
	}
	if system, _ := os.ReadFile(systemPath); !strings.Contains(string(system), "system-entry") {
		t.Fatal("系统日志必须始终落盘")
	}
}
