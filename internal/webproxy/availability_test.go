package webproxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"andey-proxy/internal/config"
	"github.com/go-chi/chi/v5"
)

func TestBrokenSiteDoesNotBlockOtherSites(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	bad := occupied.Addr().String()
	cfg, svc := newTestService(t)
	addSite(cfg, config.Site{ID: "bad", Name: "bad", Enabled: true, Listen: bad})
	addSite(cfg, config.Site{ID: "good", Name: "good", Enabled: true, Listen: freeRuleAPIAddr(t)})
	svc.Start()
	t.Cleanup(svc.Stop)
	router := chi.NewRouter()
	RegisterRoutes(router, cfg, svc)
	if r := callWebAPI(t, router, "POST", "/api/sites/good/rules", `{"name":"n","type":"redirect","enabled":true,"redirectUrl":"https://example.com"}`); r.Code != 200 {
		t.Fatal("rule change blocked by unrelated broken site:", r.Code, r.Body.String())
	}
	if r := callWebAPI(t, router, "POST", "/api/sites", `{"name":"n2","enabled":true,"listen":"`+freeRuleAPIAddr(t)+`","rules":[]}`); r.Code != 200 {
		t.Fatal("create blocked by unrelated broken site:", r.Code, r.Body.String())
	}
	if r := callWebAPI(t, router, "POST", "/api/backend-pools", `{"name":"p","nodes":[{"url":"http://127.0.0.1:9","weight":1,"enabled":true}]}`); r.Code != 200 {
		t.Fatal("pool save reported failure for unrelated broken site:", r.Code, r.Body.String())
	}
	if status, msg := svc.SiteStatus("bad"); msg == "" {
		t.Fatal("broken site no longer reports its error:", status)
	}
	// 自身启动失败仍须回滚
	before := len(cfg.Sites)
	if r := callWebAPI(t, router, "POST", "/api/sites", `{"name":"n3","enabled":true,"listen":"`+bad+`","rules":[]}`); r.Code != 409 && r.Code != 400 {
		t.Fatal("own conflict accepted:", r.Code)
	}
	if len(cfg.Sites) != before {
		t.Fatal("failed site was kept")
	}
	occupied2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied2.Close()
	if err := cfg.Update(func(c *config.Config) error { c.Sites[1].Listen = occupied2.Addr().String(); return nil }); err != nil {
		t.Fatal(err)
	}
	if svc.ReloadSite("good") == nil || svc.ReloadSite("absent") != nil {
		t.Fatal("ReloadSite must report only the named site's error")
	}
}

func TestBasicAuthLockout(t *testing.T) {
	_, _, u := serviceFixture(t, config.SubRule{ID: "r", Name: "r", Type: "redirect", Enabled: true, RedirectURL: "http://example.com", BasicAuth: true, AuthUser: "a", AuthPass: "right"})
	try := func(pass string) *http.Response {
		req, _ := http.NewRequest("GET", u, nil)
		if pass != "" {
			req.SetBasicAuth("a", pass)
		}
		res, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	// 无凭据访问和重复的同一错误密码不会导致锁定
	for i := 0; i < 30; i++ {
		try("")
		try("stale")
	}
	if c := try("right").StatusCode; c/100 != 3 {
		t.Fatal("legitimate client locked out:", c)
	}
	for i := 1; i < basicAuthMaxFailures; i++ {
		if c := try(fmt.Sprint(i)).StatusCode; c != 401 {
			t.Fatal("early failure status:", i, c)
		}
	}
	if res := try("last"); res.StatusCode != 429 || res.Header.Get("Retry-After") != "300" {
		t.Fatal("lockout not triggered:", res.StatusCode, res.Header)
	}
	if c := try("right").StatusCode; c != 429 {
		t.Fatal("locked source could still test passwords:", c)
	}
}

func TestBasicAuthLimiterScopeAndBounds(t *testing.T) {
	l := newBasicAuthLimiter()
	rule, now := &config.SubRule{ID: "r"}, time.Unix(1000, 0)
	for i := 0; i < basicAuthMaxFailures; i++ {
		l.check(rule, fmt.Sprintf("2001:db8::%x", i+1), "a", fmt.Sprint(i), false, now)
	}
	if retry, _ := l.check(rule, "2001:db8::ffff", "a", "x", true, now); retry == 0 {
		t.Fatal("rotating IPv6 addresses bypassed lockout")
	}
	if retry, _ := l.check(rule, "2001:db8:0:1::1", "a", "x", true, now); retry != 0 {
		t.Fatal("another network was locked")
	}
	if retry, _ := l.check(&config.SubRule{ID: "other"}, "2001:db8::1", "a", "x", true, now); retry != 0 {
		t.Fatal("another rule was locked")
	}
	if retry, _ := l.check(rule, "2001:db8::1", "a", "x", true, now.Add(basicAuthWindow)); retry != 0 {
		t.Fatal("lockout did not expire")
	}
	for i := 0; i < maxBasicAuthEntries+500; i++ {
		l.check(rule, fmt.Sprintf("10.0.%d.%d", i/250, i%250), "a", "x", false, now)
	}
	if len(l.entries) > maxBasicAuthEntries {
		t.Fatal("unbounded entries:", len(l.entries))
	}
}

func TestWebDAVUploadDeadlineFollowsProgress(t *testing.T) {
	old := davReadTimeout
	davReadTimeout = 500 * time.Millisecond
	t.Cleanup(func() { davReadTimeout = old })
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	backend := httptest.NewServer(webDAVHandler(config.SubRule{RootDir: dir, FrontendPath: "/dav", WebDAVWritable: true, BasicAuth: true, MaxRequestBodyMiB: 64}))
	defer backend.Close()
	put := func(name string, gap time.Duration, chunks int) (int, error) {
		pr, pw := io.Pipe()
		go func() {
			for i := 0; i < chunks; i++ {
				if _, err := pw.Write(make([]byte, 1024)); err != nil {
					return
				}
				time.Sleep(gap)
			}
			pw.Close()
		}()
		defer pr.Close()
		req, _ := http.NewRequest("PUT", backend.URL+"/dav/"+name, pr)
		req.ContentLength = int64(chunks) * 1024
		res, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			return 0, err
		}
		res.Body.Close()
		return res.StatusCode, nil
	}
	if code, err := put("steady", 100*time.Millisecond, 20); err != nil || code != 201 {
		t.Fatal("steady upload longer than the timeout failed:", code, err)
	}
	if info, err := os.Stat(filepath.Join(dir, "steady")); err != nil || info.Size() != 20*1024 {
		t.Fatal("uploaded file incomplete:", info, err)
	}
	if code, err := put("stalled", 1500*time.Millisecond, 3); err == nil && code < 400 {
		t.Fatal("stalled upload accepted:", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "stalled")); !os.IsNotExist(err) {
		t.Fatal("stalled upload left a file:", err)
	}
}

func TestHealthProbeDoesNotFollowRedirects(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/login", http.StatusFound)
	}))
	defer backend.Close()
	_, svc, u := poolFixture(t, config.BackendPool{ID: "pool", Name: "P", Revision: 1, Nodes: []config.BackendNode{{URL: backend.URL, Weight: 1, Enabled: true}}, HealthCheck: config.HealthCheckConf{Enabled: true, Type: "http", Path: "/", IntervalSeconds: 5, TimeoutSeconds: 1, Rise: 1, Fall: 1}})
	get := func() int {
		res, err := http.DefaultTransport.RoundTrip(httptest.NewRequest("GET", u+"/a", nil))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	get() // 首次请求创建处理器并启动探测
	deadline := time.Now().Add(5 * time.Second)
	for {
		if h := svc.RuleBackendHealth("site", "a"); len(h) == 1 && h[0].LastCheck != 0 {
			if !h[0].Up || h[0].LastError != "" {
				t.Fatalf("redirecting backend marked down: %+v", h)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("probe did not run")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if code := get(); code != http.StatusFound {
		t.Fatal("redirect not proxied:", code)
	}
}

func TestCGIEnvironmentDropsUnderscoreHeaders(t *testing.T) {
	r := httptest.NewRequest("GET", "http://app.example/", nil)
	r.RemoteAddr = "203.0.113.9:1234"
	r.Header["X_Forwarded_For"] = []string{"6.6.6.6"}
	r.Header.Set("X-Custom", "kept")
	var forwarded, custom []string
	for _, v := range cgiEnvironment(r, config.SubRule{RootDir: "/srv", CGIEntry: "x.sh"}) {
		if strings.HasPrefix(v, "HTTP_X_FORWARDED_FOR=") {
			forwarded = append(forwarded, v)
		}
		if strings.HasPrefix(v, "HTTP_X_CUSTOM=") {
			custom = append(custom, v)
		}
	}
	if len(forwarded) != 1 || forwarded[0] != "HTTP_X_FORWARDED_FOR=203.0.113.9" || len(custom) != 1 {
		t.Fatal("unexpected CGI headers:", forwarded, custom)
	}
}
