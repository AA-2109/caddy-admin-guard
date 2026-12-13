package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type config struct {
	ListenAddr string
	Upstream   string
	// Tokens maps token name -> SHA-256 hash of the bearer token.
	Tokens        map[string][32]byte
	TLSCert       string
	TLSKey        string
	AuditLog      string // path, or "" / "stdout" for stdout
	AllowCIDRs    []*net.IPNet
	AllowCIDRsRaw string
	ReadOnly      bool
	MaxBodyBytes  int64
	MaxConcurrent int
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func loadConfig(args []string) (*config, error) {
	readOnlyEnv, err := envBool("READ_ONLY")
	if err != nil {
		return nil, err
	}
	fs := flag.NewFlagSet("caddy-admin-guard", flag.ContinueOnError)
	listen := fs.String("listen", envOr("LISTEN_ADDR", ":2020"),
		"listen address (env LISTEN_ADDR)")
	upstream := fs.String("upstream", envOr("UPSTREAM", "http://127.0.0.1:2019"),
		"Caddy admin API base URL (env UPSTREAM)")
	tlsCert := fs.String("tls-cert", envOr("TLS_CERT", "guard-cert.pem"),
		"TLS certificate path, generated if missing (env TLS_CERT)")
	tlsKey := fs.String("tls-key", envOr("TLS_KEY", "guard-key.pem"),
		"TLS key path, generated if missing (env TLS_KEY)")
	auditLog := fs.String("audit-log", envOr("AUDIT_LOG", "stdout"),
		"audit log path or stdout (env AUDIT_LOG)")
	allowCIDRs := fs.String("allow-cidrs", os.Getenv("ALLOW_CIDRS"),
		"comma-separated source CIDRs allowed to connect (env ALLOW_CIDRS)")
	readOnly := fs.Bool("read-only", readOnlyEnv,
		"deny all config-mutating requests (env READ_ONLY)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	cfg := &config{
		ListenAddr:    *listen,
		Upstream:      strings.TrimRight(*upstream, "/"),
		TLSCert:       *tlsCert,
		TLSKey:        *tlsKey,
		AuditLog:      *auditLog,
		AllowCIDRsRaw: strings.TrimSpace(*allowCIDRs),
		ReadOnly:      *readOnly,
		MaxBodyBytes:  10 << 20,
		MaxConcurrent: 64,
	}
	if v := strings.TrimSpace(os.Getenv("MAX_CONCURRENT")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 10000 {
			return nil, fmt.Errorf("MAX_CONCURRENT must be 1-10000, got %q", v)
		}
		cfg.MaxConcurrent = n
	}
	if v := strings.TrimSpace(os.Getenv("MAX_BODY_MIB")); v != "" {
		mib, err := strconv.ParseInt(v, 10, 64)
		if err != nil || mib < 1 || mib > 1024 {
			return nil, fmt.Errorf("MAX_BODY_MIB must be 1-1024, got %q", v)
		}
		cfg.MaxBodyBytes = mib << 20
	}

	u, err := url.Parse(cfg.Upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid UPSTREAM %q", cfg.Upstream)
	}
	if _, _, err := net.SplitHostPort(cfg.ListenAddr); err != nil {
		return nil, fmt.Errorf("invalid LISTEN_ADDR %q: %w", cfg.ListenAddr, err)
	}

	tokens, err := loadTokens()
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf(
			"no tokens configured: set TOKEN_HASH (see `caddy-admin-guard gen-token`) or TOKEN_FILE")
	}
	cfg.Tokens = tokens

	if cfg.AllowCIDRsRaw != "" {
		for _, part := range strings.Split(cfg.AllowCIDRsRaw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if !strings.Contains(part, "/") {
				// Bare IP: treat as /32 or /128.
				if strings.Contains(part, ":") {
					part += "/128"
				} else {
					part += "/32"
				}
			}
			_, ipnet, err := net.ParseCIDR(part)
			if err != nil {
				return nil, fmt.Errorf("invalid ALLOW_CIDRS entry %q: %w", part, err)
			}
			cfg.AllowCIDRs = append(cfg.AllowCIDRs, ipnet)
		}
	}
	return cfg, nil
}

// envBool parses a boolean env var strictly. A security toggle
// must never fail open on a typo (READ_ONLY=ture), so unknown
// values are a startup error, not silently false.
func envBool(key string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "", "0", "false", "no", "off":
		return false, nil
	case "1", "true", "yes", "on":
		return true, nil
	}
	return false, fmt.Errorf(
		"%s must be one of 1/true/yes/on or 0/false/no/off, got %q",
		key, os.Getenv(key))
}

// loadTokens reads TOKEN_HASH and/or TOKEN_FILE. Format, comma- or
// newline-separated entries of `name:sha256hex` (name optional,
// defaults to "default"). Only hashes are ever stored.
func loadTokens() (map[string][32]byte, error) {
	tokens := map[string][32]byte{}
	byHash := map[[32]byte]string{}
	add := func(spec string) error {
		for _, entry := range strings.FieldsFunc(spec, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r'
		}) {
			entry = strings.TrimSpace(entry)
			if entry == "" || strings.HasPrefix(entry, "#") {
				continue
			}
			name, hashHex := "default", entry
			if i := strings.LastIndex(entry, ":"); i >= 0 {
				name, hashHex = entry[:i], entry[i+1:]
			}
			if !validTokenName(name) {
				return fmt.Errorf("invalid token name %q", name)
			}
			raw, err := hex.DecodeString(strings.TrimSpace(hashHex))
			if err != nil || len(raw) != 32 {
				return fmt.Errorf(
					"token %q: hash must be 64 hex chars (SHA-256); use gen-token", name)
			}
			var sum [32]byte
			copy(sum[:], raw)
			if _, dup := tokens[name]; dup {
				return fmt.Errorf("duplicate token name %q", name)
			}
			if other, dup := byHash[sum]; dup {
				// Same secret under two names would make audit
				// attribution nondeterministic.
				return fmt.Errorf(
					"tokens %q and %q have the same hash; each name needs its own token",
					other, name)
			}
			tokens[name] = sum
			byHash[sum] = name
		}
		return nil
	}
	if spec := os.Getenv("TOKEN_HASH"); strings.TrimSpace(spec) != "" {
		if err := add(spec); err != nil {
			return nil, err
		}
	}
	if path := strings.TrimSpace(os.Getenv("TOKEN_FILE")); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("TOKEN_FILE: %w", err)
		}
		if err := add(string(data)); err != nil {
			return nil, err
		}
	}
	return tokens, nil
}
