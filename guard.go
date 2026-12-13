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
	"sort"
	"strconv"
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
	fails       int
	lockedTill  time.Time
	lockLevel   int // escalates lock duration
	lastFailure time.Time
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
	// Failures older than this no longer count toward the
	// threshold, and a clean period this long resets escalation.
	lockoutDecay = time.Hour
	// Hard bound on tracked source IPs; stale entries are pruned
	// well before this, oldest non-locked entries evicted at it.
	lockoutMaxEntries = 10000
)

// pruneLocked drops entries that are neither locked nor recent.
// Caller holds l.mu.
func (l *lockout) pruneLocked(now time.Time) {
	for ip, e := range l.entries {
		if now.Before(e.lockedTill) {
			continue
		}
		if now.Sub(e.lastFailure) > lockoutDecay {
			delete(l.entries, ip)
		}
	}
	if len(l.entries) <= lockoutMaxEntries {
		return
	}
	// Still too many (rotating source IPs): evict oldest
	// non-locked entries until within bound.
	type candidate struct {
		ip string
		at time.Time
	}
	var cands []candidate
	for ip, e := range l.entries {
		if !now.Before(e.lockedTill) {
			cands = append(cands, candidate{ip, e.lastFailure})
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].at.Before(cands[j].at) })
	// Evict in a batch (down to 90% of cap) so a rotating-IP
	// flood does not trigger a full scan per request.
	target := lockoutMaxEntries * 9 / 10
	for _, c := range cands {
		if len(l.entries) <= target {
			break
		}
		delete(l.entries, c.ip)
	}
}

// lockedFor reports whether ip is locked and for how much longer.
func (l *lockout) lockedFor(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[ip]
	if e == nil {
		return false, 0
	}
	now := l.now()
	if now.Before(e.lockedTill) {
		return true, e.lockedTill.Sub(now)
	}
	if now.Sub(e.lastFailure) > lockoutDecay {
		delete(l.entries, ip)
	}
	return false, 0
}

func (l *lockout) locked(ip string) bool {
	ok, _ := l.lockedFor(ip)
	return ok
}

// recordFailure counts a failed auth; returns true if now locked.
func (l *lockout) recordFailure(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.entries) >= lockoutMaxEntries {
		l.pruneLocked(now)
	}
	e := l.entries[ip]
	if e == nil {
		e = &lockoutEntry{}
		l.entries[ip] = e
	}
	if !e.lastFailure.IsZero() && now.Sub(e.lastFailure) > lockoutDecay &&
		!now.Before(e.lockedTill) {
		// Clean period: old failures and escalation are forgotten.
		e.fails = 0
		e.lockLevel = 0
	}
	e.lastFailure = now
	e.fails++
	if e.fails >= lockoutThreshold {
		d := lockoutBase << e.lockLevel
		if d > lockoutMax {
			d = lockoutMax
		}
		e.lockedTill = now.Add(d)
		e.lockLevel++
		e.fails = 0
		if len(l.entries) > lockoutMaxEntries {
			l.pruneLocked(now)
		}
		return true
	}
	if len(l.entries) > lockoutMaxEntries {
		l.pruneLocked(now)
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
		// Explicitly deny root mutation (POST /config/ cleans to
		// /config, but do not rely on that accident): replacing
		// the whole config goes through POST /load, which gets
		// its admin section inspected.
		if p == "/config/" {
			return false
		}
		// Never let the API rewrite its own admin endpoint config.
		// Exact segment match: /config/administrator is an
		// ordinary config key and stays allowed.
		if p == "/config/admin" || strings.HasPrefix(p, "/config/admin/") {
			return false
		}
		return true
	}
	return false
}

// loadBodyAdminViolation inspects a POST /load JSON body and
// returns a refusal reason, or "" if the body is acceptable.
//
// Policy (accident prevention for trusted token holders): the
// admin section must be absent, or contain only
//   - "listen": a loopback TCP address (localhost / 127.0.0.0/8 /
//     ::1). "off", wildcard, LAN addresses and unix sockets are
//     refused: they would move or kill the raw admin API the
//     guard forwards to.
//   - "enforce_origin": true only. If "origins" is present,
//     enforce_origin must be explicitly true.
//   - "origins": list of strings (only meaningful with the above).
//
// Any other admin key — notably "remote" (the mTLS listener),
// which would open a second, unguarded admin endpoint — is
// refused. Unparseable bodies fail closed.
func loadBodyAdminViolation(body []byte) string {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return "request body is not valid JSON"
	}
	rawAdmin, present := doc["admin"]
	if !present || string(rawAdmin) == "null" {
		return ""
	}
	var admin map[string]json.RawMessage
	if err := json.Unmarshal(rawAdmin, &admin); err != nil {
		return "admin section is not an object"
	}
	for key := range admin {
		switch key {
		case "listen", "enforce_origin", "origins":
		default:
			return "admin." + key + " may not be set through the guard"
		}
	}
	if raw, ok := admin["listen"]; ok {
		var listen string
		if err := json.Unmarshal(raw, &listen); err != nil {
			return "admin.listen is not a string"
		}
		if !isLoopbackListen(listen) {
			return "admin.listen must stay on loopback"
		}
	}
	enforce := false
	if raw, ok := admin["enforce_origin"]; ok {
		if err := json.Unmarshal(raw, &enforce); err != nil {
			return "admin.enforce_origin is not a boolean"
		}
		if !enforce {
			return "admin.enforce_origin may not be disabled"
		}
	}
	if raw, ok := admin["origins"]; ok {
		var origins []string
		if err := json.Unmarshal(raw, &origins); err != nil {
			return "admin.origins is not a list of strings"
		}
		if !enforce {
			return "admin.origins requires admin.enforce_origin=true"
		}
	}
	return ""
}

// isLoopbackListen reports whether a Caddy admin listen address
// is a loopback TCP address like "localhost:2019" or
// "127.0.0.1:2019" or "[::1]:2019".
func isLoopbackListen(listen string) bool {
	listen = strings.TrimSpace(listen)
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// --- guard handler --------------------------------------------------

type guard struct {
	cfg    *config
	audit  *slog.Logger
	lock   *lockout
	client *http.Client
	sem    chan struct{} // concurrency limit
}

func newGuard(cfg *config, audit *slog.Logger) *guard {
	maxConcurrent := cfg.MaxConcurrent
	if maxConcurrent < 1 {
		maxConcurrent = 64
	}
	return &guard{
		cfg:   cfg,
		audit: audit,
		lock:  newLockout(),
		sem:   make(chan struct{}, maxConcurrent),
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
// The scheme is case-insensitive per RFC 7235. Duplicate
// Authorization headers are malformed and rejected outright
// (first-wins would let a smuggled second header confuse
// downstream logging/proxies); the caller answers 400 for those.
func (g *guard) authenticate(r *http.Request) (name string, ok, malformed bool) {
	values := r.Header.Values("Authorization")
	if len(values) > 1 {
		return "", false, true
	}
	if len(values) == 0 {
		return "", false, false
	}
	scheme, token, found := strings.Cut(values[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") ||
		token == "" || strings.ContainsAny(token, " \t") {
		return "", false, false
	}
	sum := sha256.Sum256([]byte(token))
	for n, hash := range g.cfg.Tokens {
		if subtle.ConstantTimeCompare(sum[:], hash[:]) == 1 {
			name = n
		}
	}
	return name, name != "", false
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

	// Concurrency limit: shed load instead of queueing unbounded
	// work (slow upstream, connection floods).
	select {
	case g.sem <- struct{}{}:
		defer func() { <-g.sem }()
	default:
		rec.Header().Set("Retry-After", "1")
		http.Error(rec, "busy", http.StatusServiceUnavailable)
		return
	}

	// CIDR allowlist applies to everything, including /healthz:
	// no unauthenticated liveness oracle for disallowed sources.
	if !g.cidrAllowed(ip) {
		http.Error(rec, "forbidden", http.StatusForbidden)
		return
	}

	// Unauthenticated health check: reveals nothing but liveness.
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
		rec.Header().Set("Content-Type", "text/plain")
		io.WriteString(rec, "ok\n")
		return
	}

	if locked, remaining := g.lock.lockedFor(ip); locked {
		secs := int(remaining.Seconds()) + 1
		rec.Header().Set("Retry-After", strconv.Itoa(secs))
		http.Error(rec, "too many failed attempts", http.StatusTooManyRequests)
		return
	}
	name, ok, malformed := g.authenticate(r)
	if malformed {
		http.Error(rec, "bad request", http.StatusBadRequest)
		return
	}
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
	if r.Method == http.MethodPost && p == "/load" {
		if reason := loadBodyAdminViolation(body); reason != "" {
			http.Error(rec, "refusing /load: "+reason,
				http.StatusForbidden)
			return
		}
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

// requestStripHeaders are client headers never forwarded upstream:
// Origin can trip Caddy's origin checks, Cookie is meaningless to
// the admin API, and forwarding headers would let a client spoof
// its apparent source in Caddy's logs.
var requestStripHeaders = map[string]bool{
	"Origin":            true,
	"Cookie":            true,
	"Forwarded":         true,
	"X-Forwarded-For":   true,
	"X-Forwarded-Host":  true,
	"X-Forwarded-Proto": true,
	"X-Forwarded-Port":  true,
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
		canon := http.CanonicalHeaderKey(k)
		if hopHeaders[canon] || requestStripHeaders[canon] {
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
