// Command caddy-admin-guard is an authenticated proxy for Caddy's
// admin API. Caddy's admin API has no authentication and must stay
// on loopback; this daemon sits next to Caddy, terminates TLS,
// checks a bearer token against stored SHA-256 hashes, enforces an
// endpoint allowlist, and forwards to the loopback admin API. That
// lets management tools (e.g. Caddy Panel) live on another host
// without exposing the raw admin API.
//
// Standard library only, by design: this is a security component
// and carries no third-party supply chain.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const version = "1.0.0"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "gen-token":
			if err := genToken(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "version", "-version", "--version":
			fmt.Println("caddy-admin-guard", version)
			return
		}
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// genToken prints a fresh random token and the TOKEN_HASH entry to
// configure on the guard. The token itself is shown once; only its
// hash is stored server-side.
func genToken(args []string) error {
	fs := flag.NewFlagSet("gen-token", flag.ContinueOnError)
	name := fs.String("name", "default", "token name (for audit log / revocation)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !validTokenName(*name) {
		return fmt.Errorf("invalid token name %q (letters, digits, - and _ only)", *name)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	fmt.Printf("Token (shown once, give this to the client):\n  %s\n\n", token)
	fmt.Printf("Guard configuration (hash only, safe to store):\n  TOKEN_HASH=%s:%s\n", *name, hex.EncodeToString(sum[:]))
	return nil
}

func validTokenName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}

func run(args []string) error {
	cfg, err := loadConfig(args)
	if err != nil {
		return err
	}

	audit, closeAudit, err := openAuditLog(cfg.AuditLog)
	if err != nil {
		return err
	}
	defer closeAudit()

	cert, fingerprint, err := loadOrCreateCert(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return err
	}

	guard := newGuard(cfg, audit)
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           guard,
		TLSConfig:         tlsConfig(cert),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	names := make([]string, 0, len(cfg.Tokens))
	for name := range cfg.Tokens {
		names = append(names, name)
	}
	slog.Info("caddy-admin-guard starting",
		"version", version,
		"listen", cfg.ListenAddr,
		"upstream", cfg.Upstream,
		"read_only", cfg.ReadOnly,
		"tokens", strings.Join(names, ","),
		"allow_cidrs", cfg.AllowCIDRsRaw,
		"tls_fingerprint_sha256", fingerprint,
	)
	fmt.Fprintf(os.Stderr,
		"caddy-admin-guard %s listening on https://%s -> %s (read-only=%v)\n"+
			"TLS certificate SHA-256 fingerprint: %s\n"+
			"Verify this fingerprint in the client (e.g. CADDY_ADMIN_TLS_FINGERPRINT).\n",
		version, cfg.ListenAddr, cfg.Upstream, cfg.ReadOnly, fingerprint)

	errCh := make(chan error, 1)
	go func() {
		// Cert/key already loaded into TLSConfig.
		errCh <- srv.ListenAndServeTLS("", "")
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		slog.Info("shutting down", "signal", sig.String())
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(ctx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
