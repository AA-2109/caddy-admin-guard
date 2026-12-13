package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// loadOrCreateCert loads the TLS key pair, generating a self-signed
// ECDSA certificate when needed and persisting it (key mode 0600).
// Returns the certificate and its SHA-256 fingerprint for pinning.
//
// Recovery rules:
//   - Both files missing: generate a pair.
//   - Only one file present (crash mid-write, partial restore):
//     regenerate the pair atomically and log it; a half-pair can
//     never be served anyway.
//   - Both present but the certificate is expired/not yet valid
//     AND self-signed (i.e. one of ours): regenerate the pair and
//     log it — the fingerprint changes, clients must re-pin.
//   - Both present but invalid, mismatched, or an expired
//     CA-issued cert: refuse with an actionable error; never
//     silently overwrite an operator-supplied certificate.
func loadOrCreateCert(certPath, keyPath, listenAddr string) (tls.Certificate, string, error) {
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	switch {
	case certErr == nil && keyErr == nil:
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return tls.Certificate{}, "", fmt.Errorf(
				"loading TLS key pair %s/%s: %w (fix the files, or delete both to regenerate a self-signed pair)",
				certPath, keyPath, err)
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return tls.Certificate{}, "", fmt.Errorf("parsing TLS certificate %s: %w", certPath, err)
		}
		now := time.Now()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			if !isSelfSigned(leaf) {
				return tls.Certificate{}, "", fmt.Errorf(
					"TLS certificate %s is expired or not yet valid (valid %s to %s); renew it, or delete both %s and %s to regenerate a self-signed pair",
					certPath, leaf.NotBefore.Format(time.RFC3339),
					leaf.NotAfter.Format(time.RFC3339), certPath, keyPath)
			}
			slog.Warn("self-signed TLS certificate expired; regenerating pair (fingerprint will change)",
				"cert", certPath, "not_after", leaf.NotAfter.Format(time.RFC3339))
			return generateCert(certPath, keyPath, listenAddr)
		}
		return cert, fingerprintOf(cert), nil
	case certErr == nil || keyErr == nil:
		slog.Warn("only one of TLS cert/key exists; regenerating pair atomically",
			"cert", certPath, "key", keyPath)
		return generateCert(certPath, keyPath, listenAddr)
	default:
		return generateCert(certPath, keyPath, listenAddr)
	}
}

func isSelfSigned(cert *x509.Certificate) bool {
	// Not CheckSignatureFrom: that requires CA basic constraints,
	// which a self-signed server cert does not have.
	return bytes.Equal(cert.RawSubject, cert.RawIssuer) &&
		cert.CheckSignature(cert.SignatureAlgorithm,
			cert.RawTBSCertificate, cert.Signature) == nil
}

// certSANs collects DNS names and IPs for the generated cert:
// localhost, hostname, loopback, every unicast interface address
// (so non-pinning clients can validate https://<LAN-IP>:2020),
// and the listen host when it is a specific address/name.
func certSANs(listenAddr string) ([]string, []net.IP) {
	hostname, _ := os.Hostname()
	dnsNames := []string{"localhost"}
	if hostname != "" {
		dnsNames = append(dnsNames, hostname)
	}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	seen := map[string]bool{"127.0.0.1": true, "::1": true}
	addIP := func(ip net.IP) {
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			return
		}
		if s := ip.String(); !seen[s] {
			seen[s] = true
			ips = append(ips, ip)
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok {
				addIP(ipnet.IP)
			}
		}
	}
	if host, _, err := net.SplitHostPort(listenAddr); err == nil && host != "" {
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			addIP(ip)
		} else if host != "localhost" && host != hostname {
			dnsNames = append(dnsNames, host)
		}
	}
	return dnsNames, ips
}

func generateCert(certPath, keyPath, listenAddr string) (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	dnsNames, ips := certSANs(listenAddr)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "caddy-admin-guard"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	// Write both to temp files in their target directories, then
	// rename into place: a crash can leave at most a half-pair,
	// which the next start detects and regenerates.
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, "", err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return cert, fingerprintOf(cert), nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	} else {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, ".guard-tls-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func fingerprintOf(cert tls.Certificate) string {
	if len(cert.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Certificate[0])
	hexed := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(hexed)/2)
	for i := 0; i < len(hexed); i += 2 {
		parts = append(parts, hexed[i:i+2])
	}
	return strings.Join(parts, ":")
}

func tlsConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
}
