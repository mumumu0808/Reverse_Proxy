package webproxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"andey-proxy/internal/config"
)

func TestRuleChangeClosesUpgradedStreams(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		rw.Flush()
		io.Copy(c, rw)
	}))
	defer backend.Close()
	cfg, svc := newTestService(t)
	rule := func(id, path string) config.SubRule {
		return config.SubRule{ID: id, Name: id, Enabled: true, Type: "reverse", FrontendPath: path, Backends: []string{backend.URL}}
	}
	addSite(cfg, config.Site{ID: "s", Name: "s", Enabled: true, Listen: "127.0.0.1:0", Rules: []config.SubRule{rule("a", "/a"), rule("b", "/b")}})
	svc.Start()
	t.Cleanup(svc.Stop)
	type stream struct {
		net.Conn
		r *bufio.Reader
	}
	open := func(path string) stream {
		t.Helper()
		c, err := net.Dial("tcp", svc.ListenAddr("s"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", path)
		br := bufio.NewReader(c)
		res, err := http.ReadResponse(br, nil)
		if err != nil || res.StatusCode != 101 {
			t.Fatal("upgrade failed:", res, err)
		}
		return stream{c, br}
	}
	alive := func(s stream) bool {
		if _, err := s.Write([]byte("ping")); err != nil {
			return false
		}
		b := make([]byte, 4)
		_, err := io.ReadFull(s.r, b)
		return err == nil && string(b) == "ping"
	}
	change := func(fn func(*config.SubRule)) {
		t.Helper()
		if err := cfg.Update(func(c *config.Config) error { fn(&c.Sites[0].Rules[0]); return nil }); err != nil {
			t.Fatal(err)
		}
		if err := svc.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	a, b := open("/a"), open("/b")
	change(func(r *config.SubRule) { r.Name, r.RateLimitRPS = "renamed", 100 })
	if !alive(a) || !alive(b) {
		t.Fatal("cosmetic change interrupted streams")
	}
	change(func(r *config.SubRule) { r.IPListMode, r.IPList = "blacklist", []string{"203.0.113.1"} })
	if alive(a) {
		t.Fatal("stream survived an access control change")
	}
	a = open("/a")
	change(func(r *config.SubRule) { r.Enabled = false })
	if alive(a) {
		t.Fatal("stream survived its rule being disabled")
	}
	if !alive(b) {
		t.Fatal("unrelated rule's stream was closed")
	}
}
