package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	panelToken  = "panel-secret-token-0123456789abcdef"
	scriptToken = "script-secret-token-0123456789abcde"
)

func hashOf(token string) [32]byte { return sha256.Sum256([]byte(token)) }

type fakeUpstream struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
	status   int
}

func (f *fakeUpstream) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.requests = append(f.requests, r.Clone(r.Context()))
		f.bodies = append(f.bodies, string(body))
		f.mu.Unlock()
		// Mimic Caddy: Host must match admin listen address.
		if r.Host != "127.0.0.1:2019" && !strings.HasPrefix(r.Host, "127.0.0.1:") {
			http.Error(w, "host not allowed", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if f.status != 0 {
			w.WriteHeader(f.status)
		}
		io.WriteString(w, `{"ok":true}`)
	}
}

func (f *fakeUpstream) last() (*http.Request, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		return nil, ""
	}
	return f.requests[len(f.requests)-1], f.bodies[len(f.bodies)-1]
}

func (f *fakeUpstream) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

type testEnv struct {
	guard    *guard
	upstream *fakeUpstream
	auditBuf *bytes.Buffer
	cfg      *config
}

func newTestEnv(t *testing.T, mutate func(*config)) *testEnv {
	t.Helper()
	up := &fakeUpstream{}
	upSrv := httptest.NewServer(up.handler())
	t.Cleanup(upSrv.Close)
	// Present upstream as 127.0.0.1:<port> like a real admin API.
	upstreamURL := strings.Replace(upSrv.URL, "127.0.0.1", "127.0.0.1", 1)

	auditBuf := &bytes.Buffer{}
	cfg := &config{
		ListenAddr:   ":2020",
		Upstream:     upstreamURL,
		Tokens:       map[string][32]byte{"panel": hashOf(panelToken), "script": hashOf(scriptToken)},
		MaxBodyBytes: 10 << 20,
	}
	if mutate != nil {
		mutate(cfg)
	}
	g := newGuard(cfg, slog.New(slog.NewJSONHandler(auditBuf, nil)))
	return &testEnv{guard: g, upstream: up, auditBuf: auditBuf, cfg: cfg}
}

func (e *testEnv) do(method, target, token, body string) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	req.RemoteAddr = "192.168.1.50:12345"
	req.Host = "guard.home.arpa:2020"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.guard.ServeHTTP(rec, req)
	return rec
}

func TestAuthOKAndHeaderStrippingAndHost(t *testing.T) {
	e := newTestEnv(t, nil)
	rec := e.do("GET", "/config/", panelToken, "")
	if rec.Code != 200 {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	upReq, _ := e.upstream.last()
	if upReq == nil {
		t.Fatal("upstream not called")
	}
	if got := upReq.Header.Get("Authorization"); got != "" {
		t.Fatalf("Authorization forwarded upstream: %q", got)
	}
	// Host must be upstream's, not guard's public name.
	if strings.Contains(upReq.Host, "guard.home.arpa") {
		t.Fatalf("Host leaked guard name: %q", upReq.Host)
	}
	if !strings.HasPrefix(upReq.Host, "127.0.0.1:") {
		t.Fatalf("Host = %q, want upstream 127.0.0.1:<port>", upReq.Host)
	}
	if !strings.Contains(e.auditBuf.String(), `"token":"panel"`) {
		t.Fatalf("audit missing token name: %s", e.auditBuf)
	}
	if strings.Contains(e.auditBuf.String(), panelToken) {
		t.Fatal("audit log contains raw token")
	}
}

func TestAuthBadMissingAndNamedTokens(t *testing.T) {
	e := newTestEnv(t, nil)
	if rec := e.do("GET", "/config/", "", ""); rec.Code != 401 {
		t.Fatalf("missing token: %d", rec.Code)
	}
	if rec := e.do("GET", "/config/", "wrong-token", ""); rec.Code != 401 {
		t.Fatalf("bad token: %d", rec.Code)
	}
	if rec := e.do("GET", "/config/", scriptToken, ""); rec.Code != 200 {
		t.Fatalf("script token: %d", rec.Code)
	}
	if !strings.Contains(e.auditBuf.String(), `"token":"script"`) {
		t.Fatal("audit missing script token name")
	}
	if e.upstream.count() != 1 {
		t.Fatalf("upstream calls = %d, want 1", e.upstream.count())
	}
}

func TestAllowlist(t *testing.T) {
	e := newTestEnv(t, nil)
	allow := []struct{ method, path, body string }{
		{"GET", "/config", ""},
		{"GET", "/config/apps/http/servers", ""},
		{"GET", "/id/myroute", ""},
		{"GET", "/reverse_proxy/upstreams", ""},
		{"POST", "/adapt", "example.com {}"},
		{"POST", "/load", `{"apps":{}}`},
		{"PATCH", "/config/apps/http", `{}`},
		{"PUT", "/config/apps/http/servers/srv0", `{}`},
		{"DELETE", "/config/apps/http/servers/srv0", ""},
	}
	for _, c := range allow {
		if rec := e.do(c.method, c.path, panelToken, c.body); rec.Code != 200 {
			t.Errorf("allow %s %s: got %d", c.method, c.path, rec.Code)
		}
	}
	deny := []struct{ method, path string }{
		{"POST", "/stop"},
		{"GET", "/debug/pprof/"},
		{"GET", "/debug/vars"},
		{"POST", "/config/admin/listen"},
		{"DELETE", "/config/admin"},
		{"PUT", "/config/admin/origins"},
		{"GET", "/"},
		{"POST", "/config"}, // no trailing segment: not a mutation target
		{"GET", "/load"},
		{"POST", "/reverse_proxy/upstreams"},
	}
	for _, c := range deny {
		if rec := e.do(c.method, c.path, panelToken, `{}`); rec.Code != 403 {
			t.Errorf("deny %s %s: got %d", c.method, c.path, rec.Code)
		}
	}
}

func TestTraversalEncodingsDenied(t *testing.T) {
	e := newTestEnv(t, nil)
	paths := []string{
		"/config/../stop",
		"/config/%2e%2e/stop",
		"/config/%2E%2E%2fstop",
		"//config/",
		"/config//apps",
		"/config/%2f..%2fstop",
		"/config/..%5cstop",
		"/config/./apps",
	}
	for _, p := range paths {
		req := httptest.NewRequest("GET", "https://guard"+p, nil)
		req.RemoteAddr = "192.168.1.50:12345"
		req.Header.Set("Authorization", "Bearer "+panelToken)
		rec := httptest.NewRecorder()
		e.guard.ServeHTTP(rec, req)
		if rec.Code != 403 {
			t.Errorf("traversal %s: got %d, want 403", p, rec.Code)
		}
	}
}

func TestReadOnlyMode(t *testing.T) {
	e := newTestEnv(t, func(c *config) { c.ReadOnly = true })
	if rec := e.do("GET", "/config/", panelToken, ""); rec.Code != 200 {
		t.Fatalf("GET in read-only: %d", rec.Code)
	}
	for _, c := range []struct{ m, p string }{
		{"POST", "/load"}, {"POST", "/adapt"},
		{"PATCH", "/config/apps"}, {"DELETE", "/config/apps"},
	} {
		if rec := e.do(c.m, c.p, panelToken, `{}`); rec.Code != 403 {
			t.Errorf("read-only %s %s: got %d", c.m, c.p, rec.Code)
		}
	}
}

func TestLoadAdminRebindDenied(t *testing.T) {
	e := newTestEnv(t, nil)
	bad := `{"admin":{"listen":"0.0.0.0:2019"},"apps":{}}`
	if rec := e.do("POST", "/load", panelToken, bad); rec.Code != 403 {
		t.Fatalf("admin rebind: got %d", rec.Code)
	}
	bad2 := `{"admin":{"listen":":2019"},"apps":{}}`
	if rec := e.do("POST", "/load", panelToken, bad2); rec.Code != 403 {
		t.Fatalf("admin wildcard rebind: got %d", rec.Code)
	}
	ok := `{"admin":{"listen":"localhost:2019"},"apps":{}}`
	if rec := e.do("POST", "/load", panelToken, ok); rec.Code != 200 {
		t.Fatalf("admin loopback: got %d", rec.Code)
	}
}

func TestLockout(t *testing.T) {
	e := newTestEnv(t, nil)
	for i := 0; i < lockoutThreshold; i++ {
		e.do("GET", "/config/", "wrong", "")
	}
	// Even the correct token is refused while locked.
	if rec := e.do("GET", "/config/", panelToken, ""); rec.Code != 429 {
		t.Fatalf("locked: got %d, want 429", rec.Code)
	}
	// Different source IP unaffected.
	req := httptest.NewRequest("GET", "/config/", nil)
	req.RemoteAddr = "192.168.1.51:12345"
	req.Header.Set("Authorization", "Bearer "+panelToken)
	rec := httptest.NewRecorder()
	e.guard.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("other IP: got %d", rec.Code)
	}
}

func TestLockoutEscalatesAndExpires(t *testing.T) {
	l := newLockout()
	now := time.Now()
	l.now = func() time.Time { return now }
	for i := 0; i < lockoutThreshold; i++ {
		l.recordFailure("10.0.0.1")
	}
	if !l.locked("10.0.0.1") {
		t.Fatal("should be locked")
	}
	now = now.Add(lockoutBase + time.Second)
	if l.locked("10.0.0.1") {
		t.Fatal("lock should expire after base duration")
	}
	for i := 0; i < lockoutThreshold; i++ {
		l.recordFailure("10.0.0.1")
	}
	now = now.Add(lockoutBase + time.Second)
	if !l.locked("10.0.0.1") {
		t.Fatal("second lock should be longer (escalation)")
	}
	l.recordSuccess("10.0.0.1")
	if l.locked("10.0.0.1") {
		t.Fatal("success should clear lockout")
	}
}

func TestCIDRAllowlist(t *testing.T) {
	_, ipnet, _ := net.ParseCIDR("192.168.1.0/24")
	e := newTestEnv(t, func(c *config) { c.AllowCIDRs = []*net.IPNet{ipnet} })
	if rec := e.do("GET", "/config/", panelToken, ""); rec.Code != 200 {
		t.Fatalf("inside CIDR: %d", rec.Code)
	}
	req := httptest.NewRequest("GET", "/config/", nil)
	req.RemoteAddr = "10.9.9.9:12345"
	req.Header.Set("Authorization", "Bearer "+panelToken)
	rec := httptest.NewRecorder()
	e.guard.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("outside CIDR: got %d, want 403", rec.Code)
	}
}

func TestUpstreamDown502(t *testing.T) {
	auditBuf := &bytes.Buffer{}
	cfg := &config{
		Upstream:     "http://127.0.0.1:1",
		Tokens:       map[string][32]byte{"panel": hashOf(panelToken)},
		MaxBodyBytes: 10 << 20,
	}
	g := newGuard(cfg, slog.New(slog.NewJSONHandler(auditBuf, nil)))
	req := httptest.NewRequest("GET", "/config/", nil)
	req.RemoteAddr = "192.168.1.50:12345"
	req.Header.Set("Authorization", "Bearer "+panelToken)
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != 502 {
		t.Fatalf("upstream down: got %d, want 502", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "127.0.0.1:1") {
		t.Fatal("502 leaks upstream address")
	}
}

func TestHealthzUnauthenticated(t *testing.T) {
	e := newTestEnv(t, nil)
	rec := e.do("GET", "/healthz", "", "")
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "ok" {
		t.Fatalf("healthz: %d %q", rec.Code, rec.Body.String())
	}
}

func TestBodyCap(t *testing.T) {
	e := newTestEnv(t, func(c *config) { c.MaxBodyBytes = 16 })
	rec := e.do("POST", "/load", panelToken, strings.Repeat("x", 100))
	if rec.Code != 413 {
		t.Fatalf("oversize body: got %d, want 413", rec.Code)
	}
}

func TestQueryAndBodyPreserved(t *testing.T) {
	e := newTestEnv(t, nil)
	rec := e.do("POST", "/adapt?adapter=caddyfile", panelToken, "example.com {}")
	if rec.Code != 200 {
		t.Fatalf("adapt: %d", rec.Code)
	}
	upReq, body := e.upstream.last()
	if upReq.URL.RawQuery != "adapter=caddyfile" {
		t.Fatalf("query = %q", upReq.URL.RawQuery)
	}
	if body != "example.com {}" {
		t.Fatalf("body = %q", body)
	}
}

func TestLoadTokensParsing(t *testing.T) {
	h := hex.EncodeToString(func() []byte { s := hashOf(panelToken); return s[:] }())
	t.Setenv("TOKEN_HASH", "panel:"+h+", "+hex.EncodeToString(func() []byte { s := hashOf(scriptToken); return s[:] }()))
	t.Setenv("TOKEN_FILE", "")
	tokens, err := loadTokens()
	if err != nil {
		t.Fatal(err)
	}
	if tokens["panel"] != hashOf(panelToken) || tokens["default"] != hashOf(scriptToken) {
		t.Fatalf("tokens = %v", tokens)
	}
	t.Setenv("TOKEN_HASH", "panel:nothex")
	if _, err := loadTokens(); err == nil {
		t.Fatal("bad hash accepted")
	}
	t.Setenv("TOKEN_HASH", "bad name:"+h)
	if _, err := loadTokens(); err == nil {
		t.Fatal("bad name accepted")
	}
}

func TestGenTokenNameValidation(t *testing.T) {
	if err := genToken([]string{"-name", "bad name!"}); err == nil {
		t.Fatal("invalid name accepted")
	}
	if err := genToken([]string{"-name", "panel-1"}); err != nil {
		t.Fatal(err)
	}
}

func TestCertGenerationAndFingerprint(t *testing.T) {
	dir := t.TempDir()
	certPath := dir + "/cert.pem"
	keyPath := dir + "/key.pem"
	cert, fp, err := loadOrCreateCert(certPath, keyPath, ":2020")
	if err != nil {
		t.Fatal(err)
	}
	if fp == "" || !strings.Contains(fp, ":") {
		t.Fatalf("fingerprint = %q", fp)
	}
	// Second load returns same cert/fingerprint (persisted).
	_, fp2, err := loadOrCreateCert(certPath, keyPath, ":2020")
	if err != nil || fp2 != fp {
		t.Fatalf("reload fingerprint %q vs %q err %v", fp2, fp, err)
	}
	_ = cert
}
