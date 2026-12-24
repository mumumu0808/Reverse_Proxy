package forward

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"andey-proxy/internal/config"
	"github.com/go-chi/chi/v5"
)

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// idleFixture 启动 idleTimeout=1s 的转发，backend 处理唯一的后端连接。
func idleFixture(t *testing.T, backend func(net.Conn)) *net.TCPConn {
	t.Helper()
	b, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	go func() {
		if c, err := b.Accept(); err == nil {
			defer c.Close()
			backend(c)
		}
	}()
	addr := freeTCPAddr(t)
	s := NewService(&config.Config{Forwards: []config.ForwardRule{{ID: "r", Name: "r", Enabled: true, Proto: "tcp", Listen: addr, Targets: []string{b.Addr().String()}, IdleTimeout: 1}}})
	s.Start()
	t.Cleanup(s.Stop)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(15 * time.Second))
	return c.(*net.TCPConn)
}

func stream(c net.Conn) {
	for i := 0; i < 35; i++ {
		if _, err := c.Write([]byte("data")); err != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestOneWayStreamsOutliveIdleTimeout(t *testing.T) {
	const want = 35 * 4
	t.Run("download", func(t *testing.T) {
		t.Parallel()
		eof := make(chan time.Duration, 1)
		c := idleFixture(t, func(c net.Conn) {
			start := time.Now()
			go func() { io.Copy(io.Discard, c); eof <- time.Since(start) }()
			stream(c)
		})
		if n, err := io.Copy(io.Discard, c); err != nil || n != want {
			t.Fatalf("download truncated: %d bytes, %v", n, err)
		}
		if d := <-eof; d < 3*time.Second {
			t.Fatalf("backend saw EOF after %v while download was active", d)
		}
	})
	t.Run("download after client half close", func(t *testing.T) {
		t.Parallel()
		c := idleFixture(t, func(c net.Conn) { io.Copy(io.Discard, c); stream(c) })
		c.CloseWrite()
		if n, err := io.Copy(io.Discard, c); err != nil || n != want {
			t.Fatalf("half-closed download truncated: %d bytes, %v", n, err)
		}
	})
	t.Run("upload", func(t *testing.T) {
		t.Parallel()
		got := make(chan int64, 1)
		c := idleFixture(t, func(c net.Conn) { n, _ := io.Copy(io.Discard, c); got <- n })
		stream(c)
		c.CloseWrite()
		if n := <-got; n != want {
			t.Fatalf("upload truncated: %d bytes", n)
		}
	})
}

func TestIdleAndStalledConnectionsStillClose(t *testing.T) {
	t.Run("idle", func(t *testing.T) {
		t.Parallel()
		c := idleFixture(t, func(c net.Conn) { io.Copy(io.Discard, c) })
		start := time.Now()
		if _, err := io.Copy(io.Discard, c); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d < 800*time.Millisecond || d > 4*time.Second {
			t.Fatalf("idle connection closed after %v, want about 1s", d)
		}
	})
	t.Run("client stops reading", func(t *testing.T) {
		t.Parallel()
		done := make(chan struct{})
		idleFixture(t, func(c net.Conn) {
			defer close(done)
			buf := make([]byte, 64<<10)
			for {
				if _, err := c.Write(buf); err != nil {
					return
				}
			}
		})
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("stalled connection never released")
		}
	})
}

func TestBrokenRuleDoesNotBlockOtherRules(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfg, err := config.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cfg.State().Close() })
	cfg.Update(func(c *config.Config) error {
		c.Forwards = []config.ForwardRule{{ID: "bad", Name: "bad", Enabled: true, Proto: "tcp", Listen: occupied.Addr().String(), Targets: []string{"127.0.0.1:1"}}}
		return nil
	})
	s := NewService(cfg)
	s.Start()
	defer s.Stop()
	router := chi.NewRouter()
	RegisterRoutes(router, cfg, s)
	call := func(method, path, body string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w.Code
	}
	body := func(listen string) string {
		return `{"name":"n","enabled":true,"proto":"tcp","listen":"` + listen + `","targets":["127.0.0.1:1"]}`
	}
	if code := call("POST", "/api/forwards", body(freeTCPAddr(t))); code != http.StatusOK {
		t.Fatal("create blocked by unrelated broken rule:", code)
	}
	id := cfg.Forwards[1].ID
	if code := call("PUT", "/api/forwards/"+id, body(freeTCPAddr(t))); code != http.StatusOK {
		t.Fatal("update blocked by unrelated broken rule:", code)
	}
	for i := 0; i < 2; i++ {
		if code := call("POST", "/api/forwards/"+id+"/toggle", ""); code != http.StatusOK {
			t.Fatal("toggle blocked by unrelated broken rule:", code)
		}
	}
	// 自身端口冲突仍须回滚
	good := cfg.Forwards[1].Listen
	if code := call("PUT", "/api/forwards/"+id, body(occupied.Addr().String())); code != http.StatusConflict {
		t.Fatal("own conflict accepted:", code)
	}
	if status, _ := s.RuleStatus(id); cfg.Forwards[1].Listen != good || status != "listening" {
		t.Fatal("own conflict not rolled back:", cfg.Forwards[1].Listen, status)
	}
	if code := call("POST", "/api/forwards", body(occupied.Addr().String())); code != http.StatusConflict || len(cfg.Forwards) != 2 {
		t.Fatal("conflicting create kept:", code, len(cfg.Forwards))
	}
}

func TestTCPForwardFailsOverToReachableTarget(t *testing.T) {
	b, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	go func() {
		for {
			c, err := b.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("ok"))
			c.Close()
		}
	}()
	addr := freeTCPAddr(t)
	s := NewService(&config.Config{Forwards: []config.ForwardRule{{ID: "r", Name: "r", Enabled: true, Proto: "tcp", Listen: addr, Targets: []string{freeTCPAddr(t), b.Addr().String()}}}})
	s.Start()
	defer s.Stop()
	for i := 0; i < 20; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		got, _ := io.ReadAll(c)
		c.Close()
		if string(got) != "ok" {
			t.Fatalf("connection %d was not failed over: %q", i, got)
		}
	}
}
