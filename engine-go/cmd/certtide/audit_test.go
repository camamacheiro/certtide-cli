package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/audit"
	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

type cliFakeCT struct {
	calls int
	certs []audit.CTCert
}

func (f *cliFakeCT) Fetch(ctx context.Context, hostname string) ([]audit.CTCert, string, error) {
	f.calls++
	return f.certs, "certspotter", nil
}

func startCLILoopbackTLS(t *testing.T, dnsName, issuerOrg string, nb, na time.Time) (string, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "CLI CA", Organization: []string{issuerOrg}},
		NotBefore:             nb.Add(-30 * 24 * time.Hour),
		NotAfter:              na.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(22),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), pool
}

func TestAuditCLIJSONTableFileAndExitCodes(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	nb := now.Add(-10 * 24 * time.Hour)
	na := now.Add(80 * 24 * time.Hour)
	addr, pool := startCLILoopbackTLS(t, "app.contoso.com", "Let's Encrypt", nb, na)

	prober := tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: staticResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
		RootCAs: pool,
		Now:     func() time.Time { return now },
	})
	ct := &cliFakeCT{
		certs: []audit.CTCert{{
			Names:     []string{"app.contoso.com"},
			Issuer:    "CN=CLI CA, O=Let's Encrypt",
			Serial:    "16",
			NotBefore: nb.Format("2006-01-02T15:04:05Z"),
			NotAfter:  na.Format("2006-01-02T15:04:05Z"),
			SeenAt:    nb.Format("2006-01-02T15:04:05Z"),
			Provider:  "certspotter",
		}},
	}

	// Positional target before flags + JSON output -> exit 0.
	var stdout, stderr bytes.Buffer
	code := runAudit(
		[]string{"app.contoso.com", "--format", "json"},
		&stdout,
		&stderr,
		auditDeps{Prober: prober, CT: ct, Now: func() time.Time { return now }},
	)
	if code != 0 {
		t.Fatalf("code=%d, stderr=%q", code, stderr.String())
	}
	var report audit.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v (%s)", err, stdout.String())
	}
	if report.SchemaVersion != 1 || report.Summary.Total != 1 || report.Results[0].State != "healthy" {
		t.Fatalf("report=%+v", report)
	}
	if ct.calls != 1 {
		t.Fatalf("ct.calls=%d, want 1", ct.calls)
	}

	// --no-ct skips CT and writes aligned table.
	stdout.Reset()
	stderr.Reset()
	hostsFile := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(hostsFile, []byte("app.contoso.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code = runAudit(
		[]string{"--file", hostsFile, "--no-ct", "--format=table"},
		&stdout,
		&stderr,
		auditDeps{Prober: prober, CT: ct, Now: func() time.Time { return now }},
	)
	if code != 0 || ct.calls != 1 {
		t.Fatalf("code=%d ct.calls=%d stderr=%q", code, ct.calls, stderr.String())
	}
	if !strings.Contains(stdout.String(), "TARGET") || !strings.Contains(stdout.String(), "Summary: 1 target(s)") {
		t.Fatalf("unexpected table output: %q", stdout.String())
	}

	// Unreachable host -> critical finding -> exit 1 under default --fail-on warning, exit 0 under --fail-on none.
	failProber := tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: staticResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return nil, errors.New("refused")
		},
	})
	stdout.Reset()
	stderr.Reset()
	code = runAudit([]string{"app.contoso.com"}, &stdout, &stderr, auditDeps{Prober: failProber, Now: func() time.Time { return now }})
	if code != 1 {
		t.Fatalf("code=%d, want 1 on critical finding", code)
	}
	stdout.Reset()
	code = runAudit([]string{"app.contoso.com", "--fail-on", "none"}, &stdout, &stderr, auditDeps{Prober: failProber, Now: func() time.Time { return now }})
	if code != 0 {
		t.Fatalf("code=%d, want 0 under --fail-on none", code)
	}

	// Invalid inputs -> exit 2.
	for _, badArgs := range [][]string{
		{},
		{"app.contoso.com", "--format", "xml"},
		{"app.contoso.com", "--fail-on", "bogus"},
		{"app.contoso.com", "--concurrency", "99"},
		{"app.contoso.com", "--bogus"},
	} {
		stdout.Reset()
		stderr.Reset()
		if got := runAudit(badArgs, &stdout, &stderr, auditDeps{}); got != 2 {
			t.Fatalf("args=%v exit=%d, want 2", badArgs, got)
		}
	}
}

func TestAuditCLIPartialIPFailureExitsWarning(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	nb := now.Add(-10 * 24 * time.Hour)
	na := now.Add(80 * 24 * time.Hour)
	addr, pool := startCLILoopbackTLS(t, "app.contoso.com", "Let's Encrypt", nb, na)

	partialProber := tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: staticResolver{addrs: []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("8.8.8.8"),
		}},
		DialContext: func(ctx context.Context, network, targetAddr string) (net.Conn, error) {
			ip, _, _ := net.SplitHostPort(targetAddr)
			if ip == "8.8.8.8" {
				return nil, errors.New("connection refused")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
		RootCAs: pool,
		Now:     func() time.Time { return now },
	})

	var stdout, stderr bytes.Buffer
	code := runAudit(
		[]string{"app.contoso.com", "--no-ct"},
		&stdout,
		&stderr,
		auditDeps{Prober: partialProber, Now: func() time.Time { return now }},
	)
	if code != 1 {
		t.Fatalf("code=%d, want 1 under default --fail-on warning (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "(partial)") || !strings.Contains(stdout.String(), "1/2 (1 err)") {
		t.Fatalf("stdout=%q, want (partial) and 1/2 (1 err)", stdout.String())
	}
}
