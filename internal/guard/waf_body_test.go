package guard

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSlowBodiesDoNotExhaustWAF(t *testing.T) {
	_, e := wafFixture(t, false)
	// 用请求头模拟不同来源地址
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e.InspectHTTP(w, r, r.Header.Get("X-Test-IP"), "rule", []string{"waf"}) {
			b, _ := io.ReadAll(r.Body)
			fmt.Fprint(w, len(b))
		}
	}))
	defer srv.Close()
	// 直接以 Background 上下文调用 InspectHTTP 的测试没有请求结束事件，以当前值为基准。
	wafBodies.mu.Lock()
	base := wafBodies.readers
	wafBodies.mu.Unlock()
	for i := 0; i < 32; i++ {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: app.example\r\nX-Test-IP: 198.51.100.%d\r\nContent-Length: 1000\r\n\r\na", i/8)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		wafBodies.mu.Lock()
		n := wafBodies.readers
		wafBodies.mu.Unlock()
		if n == base+32 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slow readers not admitted:", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	send := func(ip, method, body string) (int, string) {
		req, _ := http.NewRequest(method, srv.URL, strings.NewReader(body))
		req.Host = "app.example"
		req.Header.Set("X-Test-IP", ip)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set("Accept", "text/html")
		if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if code, b := send("203.0.113.1", "GET", ""); code != 200 {
		t.Fatal("GET starved by slow uploads:", code, b)
	}
	if code, b := send("203.0.113.1", "POST", "name=value"); code != 200 || b != "10" {
		t.Fatal("POST starved or body lost:", code, b)
	}
	if code, _ := send("198.51.100.0", "POST", "name=value"); code != 503 {
		t.Fatal("per-source reader limit not enforced:", code)
	}
}

func TestWAFBodyPoolBudget(t *testing.T) {
	p := &wafBodyPool{perIP: map[string]int{}}
	p.bytes = maxWAFBodyBytes - 5000
	body, err := p.read(strings.NewReader(strings.Repeat("a", 9000)), 1<<20)
	if err != errWAFBodyBudget {
		t.Fatal("budget not enforced:", err)
	}
	p.free(int64(len(body)))
	if p.bytes != maxWAFBodyBytes-5000 {
		t.Fatal("budget leaked:", p.bytes)
	}
	p.bytes = 0
	if body, err = p.read(strings.NewReader("abcdef"), 4); err != nil || string(body) != "abcd" {
		t.Fatal("limit not honoured:", string(body), err)
	}
	release, ok := p.acquire("2001:db8::1")
	if !ok || p.perIP["2001:db8::/64"] != 1 {
		t.Fatal("IPv6 source not aggregated:", p.perIP)
	}
	if release(); p.readers != 0 || len(p.perIP) != 0 {
		t.Fatal("reader slot leaked")
	}
}

func TestWAFBodyBudgetHeldUntilReplayed(t *testing.T) {
	_, e := wafFixture(t, false)
	usage := func() (int, int64) {
		wafBodies.mu.Lock()
		defer wafBodies.mu.Unlock()
		return wafBodies.readers, wafBodies.bytes
	}
	baseReaders, baseBytes := usage()
	for _, consume := range []bool{true, false} {
		inspected, proceed := make(chan struct{}), make(chan struct{})
		drained, finish := make(chan struct{}), make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !e.InspectHTTP(w, r, "203.0.113.50", "rule", []string{"waf"}) {
				t.Error("request rejected")
			}
			close(inspected)
			<-proceed
			if consume {
				if b, err := io.ReadAll(r.Body); err != nil || string(b) != "name=value" {
					t.Errorf("replayed body: %q %v", b, err)
				}
			}
			close(drained)
			<-finish
		}))
		result := make(chan error, 1)
		go func() {
			req, _ := http.NewRequest("POST", srv.URL, strings.NewReader("name=value"))
			req.Host = "app.example"
			req.Header.Set("User-Agent", "Mozilla/5.0")
			req.Header.Set("Accept", "text/html")
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			res, err := http.DefaultClient.Do(req)
			if err == nil {
				res.Body.Close()
			}
			result <- err
		}()
		<-inspected
		if r, b := usage(); r != baseReaders+1 || b != baseBytes+10 {
			t.Fatal("reservation released while the body is still buffered:", r, b)
		}
		close(proceed)
		<-drained
		if r, b := usage(); consume && (r != baseReaders || b != baseBytes) {
			t.Fatal("reservation kept after the buffer was replayed:", r, b)
		}
		close(finish)
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		srv.Close()
		deadline := time.Now().Add(5 * time.Second)
		for {
			r, b := usage()
			if r == baseReaders && b == baseBytes {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("reservation leaked after the request ended:", r, b)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}
