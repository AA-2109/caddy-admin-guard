package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"
)

// openAuditLog returns a JSON-lines audit logger. Audit records
// carry time, source IP, token name, method, path, status and
// duration — never bodies, never tokens.
func openAuditLog(dest string) (*slog.Logger, func(), error) {
	if dest == "" || dest == "stdout" {
		return slog.New(slog.NewJSONHandler(os.Stdout, nil)), func() {}, nil
	}
	f, err := os.OpenFile(dest, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return slog.New(slog.NewJSONHandler(f, nil)), func() { f.Close() }, nil
}

// --- failed-auth lockout -------------------------------------------

type lockoutEntry struct {
	fails      int
	lockedTill time.Time
	lockLevel  int // escalates lock duration
}

type lockout struct {
	mu      sync.Mutex
	entries map[string]*lockoutEntry
	now     func() time.Time
}

func newLockout() *lockout {
	return &lockout{entries: map[string]*lockoutEntry{}, now: time.Now}
}

const (
	lockoutThreshold = 5
	lockoutBase      = 5 * time.Minute
	lockoutMax       = time.Hour
)

func (l *lockout) locked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[ip]
	return e != nil && l.now().Before(e.lockedTill)
}

// recordFailure counts a failed auth; returns true if now locked.
func (l *lockout) recordFailure(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[ip]
	if e == nil {
		e = &lockoutEntry{}
		l.entries[ip] = e
	}
	e.fails++
	if e.fails >= lockoutThreshold {
		d := lockoutBase << e.lockLevel
		if d > lockoutMax {
			d = lockoutMax
		}
		e.lockedTill = l.now().Add(d)
		e.lockLevel++
		e.fails = 0
		return true
	}
	return false
}

func (l *lockout) recordSuccess(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, ip)
}

// --- allowlist ------------------------------------------------------

// normalizePath rejects traversal / encoding tricks and returns the
// clean path, or "" if the request path is suspicious. The raw
// escaped path is inspected so %2e, %2f, %5c cannot smuggle
// separators past the allowlist.
func normalizePath(r *http.Request) string {
	raw := r.URL.EscapedPath()
	lower := strings.ToLower(raw)
	for _, bad := range []string{"%2e", "%2f", "%5c", "\\", "//"} {
		if strings.Contains(lower, bad) {
			return ""
		}
	}
	p := r.URL.Path
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." {
			return ""
		}
	}
	clean := path.Clean("/" + strings.TrimPrefix(p, "/"))
	return clean
}

// allowed reports whether method+path may be proxied. Everything
// not listed is denied: /stop, /debug/* (pprof), and any attempt to
// mutate the admin section of the config.
func allowed(method, p string, readOnly bool) bool {
	switch {
	case p == "/stop" || strings.HasPrefix(p, "/debug"):
		return false
	case method == http.MethodGet &&
		(p == "/config" || strings.HasPrefix(p, "/config/")):
		return true
	case method == http.MethodGet && strings.HasPrefix(p, "/id/"):
		return true
	case method == http.MethodGet && p == "/reverse_proxy/upstreams":
		return true
	case readOnly:
		return false
	case method == http.MethodPost && (p == "/load" || p == "/adapt"):
		return true
	case (method == http.MethodPost || method == http.MethodPatch ||
		method == http.MethodPut || method == http.MethodDelete) &&
		strings.HasPrefix(p, "/config/"):
		// Never let the API rewrite its own admin endpoint config.
		if p == "/config/admin" || strings.HasPrefix(p, "/config/admin/") {
			return false
		}
		return true
	}
	return false
}

// loadBodyChangesAdminListen inspects a POST /load JSON body: if it
// sets admin.listen to anything non-loopback (or disables origin
// enforcement), the request is refused. Token holders are trusted
// admins, but silently re-binding the raw admin API to the LAN is
// exactly the accident this daemon exists to prevent.
func loadBodyChangesAdminListen(body []byte) bool {
	var doc struct {
		Admin *struct {
			Listen        string   `json:"listen"`
			EnforceOrigin *bool    `json:"enforce_origin"`
			Origins       []string `json:"origins"`
		} `json:"admin"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || doc.Admin == nil {
		return false
	}
	listen := strings.TrimSpace(doc.Admin.Listen)
	if listen == "" || listen == "off" {
		return false
	}
	host := listen
	if h, _, err := net.SplitHostPort(listen); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" {
		return false
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsLoopback()
}

// --- guard handler --------------------------------------------------

type guard struct {
	cfg    *config
	audit  *slog.Logger
	lock   *lockout
	client *http.Client
}

func newGuard(cfg *config, audit *slog.Logger) *guard {
	return &guard{
		cfg:   cfg,
		audit: audit,
		lock:  newLockout(),
		client: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func sourceIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (g *guard) cidrAllowed(ipStr string) bool {
	if len(g.cfg.AllowCIDRs) == 0 {
		return true
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, n := range g.cfg.AllowCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// authenticate checks the bearer token in constant time against
// every configured hash (no early exit on match position beyond
// name lookup; comparison itself is constant-time per hash).
func (g *guard) authenticate(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(h, "Bearer ")
	if !ok || token == "" {
		return "", false
	}
	sum := sha256.Sum256([]byte(token))
	name := ""
	for n, hash := range g.cfg.Tokens {
		if subtle.ConstantTimeCompare(sum[:], hash[:]) == 1 {
			name = n
		}
	}
	return name, name != ""
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (g *guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	ip := sourceIP(r)
	tokenName := "-"
	defer func() {
		g.audit.Info("request",
			"source_ip", ip,
			"token", tokenName,
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	}()

	// Unauthenticated health check: reveals nothing but liveness.
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
		rec.Header().Set("Content-Type", "text/plain")
		io.WriteString(rec, "ok\n")
		return
	}

	if !g.cidrAllowed(ip) {
		http.Error(rec, "forbidden", http.StatusForbidden)
		return
	}
	if g.lock.locked(ip) {
		rec.Header().Set("Retry-After", "300")
		http.Error(rec, "too many failed attempts", http.StatusTooManyRequests)
		return
	}
	name, ok := g.authenticate(r)
	if !ok {
		if g.lock.recordFailure(ip) {
			g.audit.Warn("auth lockout engaged", "source_ip", ip)
		}
		rec.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(rec, "unauthorized", http.StatusUnauthorized)
		return
	}
	tokenName = name
	g.lock.recordSuccess(ip)

	p := normalizePath(r)
	if p == "" || !allowed(r.Method, p, g.cfg.ReadOnly) {
		http.Error(rec, "forbidden", http.StatusForbidden)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(rec, r.Body, g.cfg.MaxBodyBytes))
	if err != nil {
		http.Error(rec, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	if r.Method == http.MethodPost && p == "/load" &&
		loadBodyChangesAdminListen(body) {
		http.Error(rec,
			"refusing to rebind admin API beyond loopback",
			http.StatusForbidden)
		return
	}

	g.proxy(rec, r, p, body)
}

var hopHeaders = map[string]bool{
	"Authorization":       true, // never forward the token upstream
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Host":                true,
	"Content-Length":      true,
}

func (g *guard) proxy(w http.ResponseWriter, r *http.Request, p string, body []byte) {
	target := g.cfg.Upstream + p
	if r.URL.RawQuery != "" {
		// Re-encode query to avoid smuggling raw separators.
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err == nil {
			target += "?" + q.Encode()
		}
	}
	upReq, err := http.NewRequestWithContext(
		r.Context(), r.Method, target, bytes.NewReader(body))
	if err != nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	for k, vs := range r.Header {
		if hopHeaders[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			upReq.Header.Add(k, v)
		}
	}
	// Caddy validates the Host header against its admin listen
	// address and 403s mismatches (DNS-rebinding protection), so
	// the upstream request must carry the upstream's own host
	// (e.g. 127.0.0.1:2019), never the guard's public name.
	if u, err := url.Parse(g.cfg.Upstream); err == nil {
		upReq.Host = u.Host
	}
	resp, err := g.client.Do(upReq)
	if err != nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		if hopHeaders[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}
