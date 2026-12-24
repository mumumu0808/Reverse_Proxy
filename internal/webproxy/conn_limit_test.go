package webproxy

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"andey-proxy/internal/config"
)

func gatedServer(t *testing.T, gate *connGate, handler http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler, ConnState: gate.connState}
	go srv.Serve(&gatedListener{Listener: ln, gate: gate})
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func dialGate(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// get 在既有连接上发送一次请求；连接已被服务端关闭时返回错误。
func get(conn net.Conn) error {
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		return err
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, res.Body)
	return res.Body.Close()
}

func (g *connGate) counts() (open, clients, idle int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.open, len(g.perClient), g.idle.Len()
}

func waitGate(t *testing.T, g *connGate, open, clients, idle int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		o, c, i := g.counts()
		if o == open && c == clients && i == idle {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("open=%d clients=%d idle=%d, want %d/%d/%d", o, c, i, open, clients, idle)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestConnGateRecyclesIdleBeforeRejecting(t *testing.T) {
	gate := newConnGate(2)
	release := make(chan struct{})
	addr := gatedServer(t, gate, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/busy" {
			<-release
		}
	}))
	defer close(release)

	first, second := dialGate(t, addr), dialGate(t, addr)
	if err := get(first); err != nil {
		t.Fatal(err)
	}
	waitGate(t, gate, 2, 0, 1)
	if err := get(second); err != nil {
		t.Fatal(err)
	}
	waitGate(t, gate, 2, 0, 2)
	// 已满但有空闲连接：回收最久未用的，新访客仍能访问。
	third := dialGate(t, addr)
	if err := get(third); err != nil {
		t.Fatal("达到上限时应回收空闲连接:", err)
	}
	if err := get(first); err == nil {
		t.Fatal("最久未用的空闲连接应已关闭")
	}
	if err := get(second); err != nil {
		t.Fatal("较新的空闲连接不应被回收:", err)
	}
	// 没有空闲连接可回收：拒绝新连接，且不影响既有请求。
	for _, conn := range []net.Conn{second, third} {
		if _, err := io.WriteString(conn, "GET /busy HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
	}
	waitGate(t, gate, 2, 0, 0)
	if err := get(dialGate(t, addr)); err == nil {
		t.Fatal("超过上限的连接应被拒绝")
	}
	second.Close()
	third.Close()
}

func TestConnGateLimitsSingleClientAndReleases(t *testing.T) {
	gate := newConnGate(4)
	gate.clientKey = func(net.Addr) string { return "one-client" }
	addr := gatedServer(t, gate, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	a, b := dialGate(t, addr), dialGate(t, addr)
	waitGate(t, gate, 2, 1, 0)
	if err := get(dialGate(t, addr)); err == nil {
		t.Fatal("单一来源不应占满全部名额")
	}
	a.Close()
	b.Close()
	waitGate(t, gate, 0, 0, 0)
	if err := get(dialGate(t, addr)); err != nil {
		t.Fatal("名额应已归还:", err)
	}
}

func TestGateClientKey(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1:1": "", "[::1]:1": "", "192.0.2.1:1": "192.0.2.1", "[2001:db8::5]:1": "2001:db8::/64",
	} {
		addr, err := net.ResolveTCPAddr("tcp", in)
		if err != nil {
			t.Fatal(err)
		}
		if got := gateClient(addr); got != want {
			t.Fatalf("%s: got %q want %q", in, got, want)
		}
	}
}

func TestGatedConnFoundThroughWrappers(t *testing.T) {
	raw := &gatedConn{}
	if gatedOf(tls.Server(&sniffConn{Conn: raw}, &tls.Config{})) != raw || gatedOf(raw) != raw {
		t.Fatal("应能从 TLS 与嗅探包装中找到计数连接")
	}
	if a, _ := net.Pipe(); gatedOf(a) != nil {
		t.Fatal("其他连接应返回 nil")
	}
}

func TestDefaultConnLimit(t *testing.T) {
	for _, tc := range []struct {
		memoryMiB, files uint64
		want             int
	}{
		{0, 0, 2048}, {128, 4096, 256}, {256, 4096, 512}, {512, 4096, 1024},
		{1024, 4096, 1984}, {8192, 1 << 20, 8192}, {8192, 100, 64},
	} {
		if got := defaultConnLimit(tc.memoryMiB<<20, tc.files); got != tc.want {
			t.Fatalf("%+v: got %d", tc, got)
		}
	}
	if got := parseMemTotal([]byte("MemTotal:  125000 kB\nMemFree: 1 kB\n")); got != 125000<<10 {
		t.Fatal(got)
	}
}

// 停滞的上传须释放连接；持续但缓慢的上传不受总时长限制。
func TestStalledUploadIsReleased(t *testing.T) {
	oldStall, oldDrain := bodyStallTimeout, bodyDrainTimeout
	bodyStallTimeout, bodyDrainTimeout = 300*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { bodyStallTimeout, bodyDrainTimeout = oldStall, oldDrain })
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		// 上传完成后的长时间处理不受停滞时限影响。
		time.Sleep(500 * time.Millisecond)
		fmt.Fprint(w, n)
	}))
	defer backend.Close()

	cfg, svc := newTestService(t)
	addr := freeRuleAPIAddr(t)
	addSite(cfg, config.Site{ID: "s", Name: "s", Enabled: true, Listen: addr, Rules: []config.SubRule{
		{ID: "p", Name: "p", Type: "reverse", Enabled: true, FrontendPath: "/proxy", Backends: []string{backend.URL}},
		{ID: "r", Name: "r", Type: "redirect", Enabled: true, RedirectURL: "http://example.com"},
	}})
	svc.Start()
	t.Cleanup(svc.Stop)

	send := func(path string, size, chunks int) (net.Conn, *bufio.Reader) {
		conn := dialGate(t, addr)
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", path, size)
		for i := 0; i < chunks; i++ {
			time.Sleep(100 * time.Millisecond)
			if _, err := conn.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
		}
		return conn, bufio.NewReader(conn)
	}
	_, r := send("/proxy", 8, 8)
	res, err := http.ReadResponse(r, nil)
	if err != nil || res.StatusCode != 200 {
		t.Fatal("缓慢但持续的上传应成功:", res, err)
	}
	if body, _ := io.ReadAll(res.Body); string(body) != "8" {
		t.Fatalf("后端收到的长度: %s", body)
	}
	for _, path := range []string{"/proxy", "/redirect"} {
		start := time.Now()
		_, r := send(path, 1000, 1)
		if _, err := io.Copy(io.Discard, r); err != nil {
			t.Fatalf("%s: 停滞的上传未被断开: %v", path, err)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("%s: 释放过慢: %v", path, elapsed)
		}
	}
}
