package main

// Regression tests for the release-review findings.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Finding 3: /load admin-section policy.
func TestLoadAdminPolicy(t *testing.T) {
	e := newTestEnv(t, nil)
	deny := map[string]string{
		"remote listener":    `{"admin":{"remote":{"listen":":2021"}},"apps":{}}`,
		"enforce_origin off": `{"admin":{"listen":"localhost:2019","enforce_origin":false},"apps":{}}`,
		"listen off":         `{"admin":{"listen":"off"},"apps":{}}`,
		"listen wildcard":    `{"admin":{"listen":":2019"},"apps":{}}`,
		"listen LAN":         `{"admin":{"listen":"192.168.1.10:2019"},"apps":{}}`,
		"listen unix":        `{"admin":{"listen":"unix//run/caddy.sock"},"apps":{}}`,
		"origins no enforce": `{"admin":{"listen":"localhost:2019","origins":["x"]},"apps":{}}`,
		"unknown admin key":  `{"admin":{"config":{"persist":false}},"apps":{}}`,
		"admin not object":   `{"admin":"off","apps":{}}`,
		"invalid JSON":       `{"admin":`,
	}
	for name, body := range deny {
		if rec := e.do("POST", "/load", panelToken, body); rec.Code != 403 {
			t.Errorf("deny %s: got %d, want 403", name, rec.Code)
		}
	}
	allow := map[string]string{
		"no admin":        `{"apps":{}}`,
		"admin null":      `{"admin":null,"apps":{}}`,
		"loopback listen": `{"admin":{"listen":"127.0.0.1:2019"},"apps":{}}`,
		"ipv6 loopback":   `{"admin":{"listen":"[::1]:2019"},"apps":{}}`,
		"enforce on":      `{"admin":{"listen":"localhost:2019","enforce_origin":true,"origins":["panel.home.arpa"]},"apps":{}}`,
		"empty admin":     `{"admin":{},"apps":{}}`,
	}
	for name, body := range allow {
		if rec := e.do("POST", "/load", panelToken, body); rec.Code != 200 {
			t.Errorf("allow %s: got %d (%s), want 200", name, rec.Code, rec.Body)
		}
	}
}

// Finding 3b: root config mutation denied explicitly, and
// /config/administrator is an ordinary key (table accuracy).
func TestRootMutationExplicitlyDenied(t *testing.T) {
	for _, p := range []string{"/config", "/config/"} {
		for _, m := range []string{"POST", "PATCH", "PUT", "DELETE"} {
			if allowed(m, p, false) {
				t.Errorf("allowed(%s, %q) = true, want false", m, p)
			}
		}
	}
	e := newTestEnv(t, nil)
	if rec := e.do("POST", "/config/", panelToken, `{}`); rec.Code != 403 {
		t.Errorf("POST /config/: got %d, want 403", rec.Code)
	}
	if rec := e.do("PUT", "/config/administrator", panelToken, `{}`); rec.Code != 200 {
		t.Errorf("PUT /config/administrator: got %d, want 200", rec.Code)
	}
	// HEAD/OPTIONS are not allowlisted anywhere.
	for _, m := range []string{"HEAD", "OPTIONS"} {
		if rec := e.do(m, "/config/", panelToken, ""); rec.Code != 403 {
			t.Errorf("%s /config/: got %d, want 403", m, rec.Code)
		}
	}
}

// Finding 4: lockout decay, escalation reset, pruning, Retry-After.
func TestLockoutDecayAndPrune(t *testing.T) {
	l := newLockout()
	now := time.Now()
	l.now = func() time.Time { return now }

	// 4 failures, then a clean period: count decays.
	for i := 0; i < lockoutThreshold-1; i++ {
		l.recordFailure("10.0.0.2")
	}
	now = now.Add(lockoutDecay + time.Minute)
	l.recordFailure("10.0.0.2")
	if l.locked("10.0.0.2") {
		t.Fatal("decayed failures should not lock")
	}

	// Lock, wait out lock + decay: escalation resets to base.
	for i := 0; i < lockoutThreshold; i++ {
		l.recordFailure("10.0.0.3")
	}
	locked, remaining := l.lockedFor("10.0.0.3")
	if !locked || remaining <= lockoutBase-time.Minute || remaining > lockoutBase {
		t.Fatalf("lockedFor = %v, %v; want ~%v", locked, remaining, lockoutBase)
	}
	now = now.Add(lockoutBase + lockoutDecay + time.Minute)
	for i := 0; i < lockoutThreshold; i++ {
		l.recordFailure("10.0.0.3")
	}
	_, remaining = l.lockedFor("10.0.0.3")
	if remaining > lockoutBase {
		t.Fatalf("escalation should reset after clean period, remaining %v", remaining)
	}

	// Pruning bounds the map under rotating IPs.
	for i := 0; i < lockoutMaxEntries+100; i++ {
		ip := net.IPv4(10, byte(i>>16), byte(i>>8), byte(i)).String()
		l.recordFailure(ip)
	}
	l.mu.Lock()
	n := len(l.entries)
	l.mu.Unlock()
	if n > lockoutMaxEntries {
		t.Fatalf("entries = %d, want <= %d", n, lockoutMaxEntries)
	}
}

func TestRetryAfterReflectsEscalation(t *testing.T) {
	e := newTestEnv(t, nil)
	now := time.Now()
	e.guard.lock.now = func() time.Time { return now }
	for i := 0; i < lockoutThreshold; i++ {
		e.do("GET", "/config/", "wrong", "")
	}
	rec := e.do("GET", "/config/", panelToken, "")
	if rec.Code != 429 {
		t.Fatalf("got %d, want 429", rec.Code)
	}
	secs, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	if err != nil || secs <= 240 || secs > 301 {
		t.Fatalf("Retry-After = %q, want ~300", rec.Header().Get("Retry-After"))
	}
	// Second lock escalates: Retry-After must exceed 300.
	now = now.Add(lockoutBase + time.Second)
	for i := 0; i < lockoutThreshold; i++ {
		e.do("GET", "/config/", "wrong", "")
	}
	rec = e.do("GET", "/config/", panelToken, "")
	secs, _ = strconv.Atoi(rec.Header().Get("Retry-After"))
	if secs <= 300 {
		t.Fatalf("escalated Retry-After = %d, want > 300", secs)
	}
}

// Finding 5: strict bool parsing.
func TestEnvBoolStrict(t *testing.T) {
	for v, want := range map[string]bool{
		"": false, "0": false, "false": false, "no": false, "off": false,
		"1": true, "true": true, "yes": true, "on": true, " TRUE ": true,
	} {
		t.Setenv("READ_ONLY", v)
		got, err := envBool("READ_ONLY")
		if err != nil || got != want {
			t.Errorf("envBool(%q) = %v, %v; want %v", v, got, err, want)
		}
	}
	for _, v := range []string{"ture", "2", "enabled", "y"} {
		t.Setenv("READ_ONLY", v)
		if _, err := envBool("READ_ONLY"); err == nil {
			t.Errorf("envBool(%q) accepted, want error", v)
		}
		// And loadConfig refuses to start.
		t.Setenv("TOKEN_HASH", "panel:"+hex.EncodeToString(func() []byte { s := hashOf(panelToken); return s[:] }()))
		if _, err := loadConfig(nil); err == nil {
			t.Errorf("loadConfig with READ_ONLY=%q accepted", v)
		}
	}
}

// Finding 10: healthz subject to CIDR; concurrency limit.
func TestHealthzCIDRAndConcurrency(t *testing.T) {
	_, ipnet, _ := net.ParseCIDR("192.168.1.0/24")
	e := newTestEnv(t, func(c *config) { c.AllowCIDRs = []*net.IPNet{ipnet} })
	if rec := e.do("GET", "/healthz", "", ""); rec.Code != 200 {
		t.Fatalf("healthz inside CIDR: %d", rec.Code)
	}
	req := httptest.NewRequest("GET", "/healthz", nil)
	req.RemoteAddr = "10.9.9.9:12345"
	rec := httptest.NewRecorder()
	e.guard.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("healthz outside CIDR: got %d, want 403", rec.Code)
	}

	// Concurrency: fill the semaphore, next request gets 503.
	e2 := newTestEnv(t, func(c *config) { c.MaxConcurrent = 1 })
	e2.guard.sem <- struct{}{}
	if rec := e2.do("GET", "/config/", panelToken, ""); rec.Code != 503 {
		t.Fatalf("over concurrency limit: got %d, want 503", rec.Code)
	}
	<-e2.guard.sem
	if rec := e2.do("GET", "/config/", panelToken, ""); rec.Code != 200 {
		t.Fatalf("after release: got %d, want 200", rec.Code)
	}
}

// Finding 11: bearer case-insensitivity, duplicate header rejection.
func TestBearerCaseAndDuplicateHeader(t *testing.T) {
	e := newTestEnv(t, nil)
	for _, scheme := range []string{"bearer", "BEARER", "BeArEr"} {
		req := httptest.NewRequest("GET", "/config/", nil)
		req.RemoteAddr = "192.168.1.50:12345"
		req.Header.Set("Authorization", scheme+" "+panelToken)
		rec := httptest.NewRecorder()
		e.guard.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Errorf("scheme %q: got %d, want 200", scheme, rec.Code)
		}
	}
	req := httptest.NewRequest("GET", "/config/", nil)
	req.RemoteAddr = "192.168.1.50:12345"
	req.Header.Add("Authorization", "Bearer "+panelToken)
	req.Header.Add("Authorization", "Bearer "+scriptToken)
	rec := httptest.NewRecorder()
	e.guard.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("duplicate Authorization: got %d, want 400", rec.Code)
	}
}

// Finding 12: duplicate hash under two names rejected.
func TestDuplicateTokenHashRejected(t *testing.T) {
	h := hex.EncodeToString(func() []byte { s := hashOf(panelToken); return s[:] }())
	t.Setenv("TOKEN_HASH", "panel:"+h+",script:"+h)
	t.Setenv("TOKEN_FILE", "")
	if _, err := loadTokens(); err == nil {
		t.Fatal("duplicate hash accepted")
	}
}

// Finding 15: Origin/Cookie/X-Forwarded-* stripped upstream.
func TestClientHeadersStripped(t *testing.T) {
	e := newTestEnv(t, nil)
	req := httptest.NewRequest("GET", "/config/", nil)
	req.RemoteAddr = "192.168.1.50:12345"
	req.Header.Set("Authorization", "Bearer "+panelToken)
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Cookie", "session=abc")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("X-Forwarded-Host", "evil.example")
	req.Header.Set("Forwarded", "for=1.2.3.4")
	req.Header.Set("X-Custom", "kept")
	rec := httptest.NewRecorder()
	e.guard.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("got %d", rec.Code)
	}
	upReq, _ := e.upstream.last()
	for _, h := range []string{"Origin", "Cookie", "X-Forwarded-For", "X-Forwarded-Host", "Forwarded", "Authorization"} {
		if got := upReq.Header.Get(h); got != "" {
			t.Errorf("%s forwarded upstream: %q", h, got)
		}
	}
	if got := upReq.Header.Get("X-Custom"); got != "kept" {
		t.Errorf("X-Custom = %q, want kept", got)
	}
}

// Finding 13: SANs, half-pair recovery, expired self-signed regen,
// expired CA-issued refusal.
func TestCertSANsIncludeListenIP(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	cert, _, err := loadOrCreateCert(certPath, keyPath, "192.168.1.10:2020")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ip := range leaf.IPAddresses {
		if ip.String() == "192.168.1.10" {
			found = true
		}
	}
	if !found {
		t.Fatalf("SAN IPs %v missing listen IP", leaf.IPAddresses)
	}
	// Key mode 0600.
	info, _ := os.Stat(keyPath)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %o, want 600", info.Mode().Perm())
	}
}

func TestCertHalfPairRegenerated(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	_, fp1, err := loadOrCreateCert(certPath, keyPath, ":2020")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	_, fp2, err := loadOrCreateCert(certPath, keyPath, ":2020")
	if err != nil {
		t.Fatalf("half-pair should regenerate: %v", err)
	}
	if fp2 == fp1 {
		t.Fatal("fingerprint should change after regeneration")
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatal("key not recreated")
	}
}

func writeExpiredCert(t *testing.T, certPath, keyPath string, caSigned bool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().AddDate(-2, 0, 0),
		NotAfter:     time.Now().AddDate(-1, 0, 0),
	}
	parent := tmpl
	signer := key
	if caSigned {
		caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		parent = &x509.Certificate{
			SerialNumber:          big.NewInt(2),
			Subject:               pkix.Name{CommonName: "test-ca"},
			NotBefore:             time.Now().AddDate(-2, 0, 0),
			NotAfter:              time.Now().AddDate(2, 0, 0),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		signer = caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func TestExpiredSelfSignedRegenerated(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeExpiredCert(t, certPath, keyPath, false)
	cert, _, err := loadOrCreateCert(certPath, keyPath, ":2020")
	if err != nil {
		t.Fatalf("expired self-signed should regenerate: %v", err)
	}
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	if time.Now().After(leaf.NotAfter) {
		t.Fatal("regenerated cert still expired")
	}
}

func TestExpiredCASignedRefused(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeExpiredCert(t, certPath, keyPath, true)
	if _, _, err := loadOrCreateCert(certPath, keyPath, ":2020"); err == nil {
		t.Fatal("expired CA-signed cert should be refused, not overwritten")
	}
}

// Finding 6: add-token appends hash (incl. quoted TOKEN_HASH),
// rejects duplicates, preserves other lines and mode.
func TestAppendTokenHashToEnvFile(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "guard.env")
	h1 := hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("a")); return s[:] }())
	h2 := hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("b")); return s[:] }())
	content := "LISTEN_ADDR=:2020\nTOKEN_HASH=\"panel:" + h1 + "\"\n# keep\n"
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := appendTokenHashToEnvFile(envPath, "script", h2); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(envPath)
	want := "TOKEN_HASH=\"panel:" + h1 + ",script:" + h2 + "\""
	if !strings.Contains(string(data), want) {
		t.Fatalf("quoted append wrong:\n%s\nwant line %s", data, want)
	}
	if !strings.Contains(string(data), "# keep") {
		t.Fatal("unrelated line lost")
	}
	info, _ := os.Stat(envPath)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}
	if err := appendTokenHashToEnvFile(envPath, "script", h1); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if err := appendTokenHashToEnvFile(envPath, "other", h2); err == nil {
		t.Fatal("duplicate hash accepted")
	}

	// No TOKEN_HASH line at all: created.
	env2 := filepath.Join(dir, "guard2.env")
	os.WriteFile(env2, []byte("LISTEN_ADDR=:2020\n"), 0o600)
	if err := appendTokenHashToEnvFile(env2, "panel", h1); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(env2)
	if !strings.Contains(string(data), "TOKEN_HASH=panel:"+h1+"\n") {
		t.Fatalf("created line wrong:\n%s", data)
	}
	// The resulting file must actually load as tokens.
	t.Setenv("TOKEN_HASH", "")
	t.Setenv("TOKEN_FILE", "")
	raw, _ := os.ReadFile(envPath)
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "TOKEN_HASH=") {
			t.Setenv("TOKEN_HASH", strings.Trim(strings.TrimPrefix(line, "TOKEN_HASH="), "\""))
		}
	}
	tokens, err := loadTokens()
	if err != nil || len(tokens) != 2 {
		t.Fatalf("loadTokens after append: %v %v", tokens, err)
	}
}

func TestVersionDefault(t *testing.T) {
	if version != "0.1.0" {
		t.Fatalf("version = %q, want 0.1.0 default", version)
	}
}
