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
	"strings"
	"testing"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/saml"
	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

type staticResolver struct {
	addrs []netip.Addr
	err   error
}

func (r staticResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return r.addrs, r.err
}

func TestBareCommandPrintsVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr, nil, nil); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if got := stdout.String(); got != "certtide 0.0.0-dev\n" {
		t.Fatalf("stdout = %q, want exact version line", got)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestVersionCommandPrintsVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"version"}, &stdout, &stderr, nil, nil); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if got := stdout.String(); got != "certtide 0.0.0-dev\n" {
		t.Fatalf("stdout = %q, want exact version line", got)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

func TestVersionCommandRejectsExtraArgs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"version", "extra"}, &stdout, &stderr, nil, nil); code == 0 {
		t.Fatal("exit code = 0, want non-zero")
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "usage") {
		t.Fatalf("stderr = %q, want usage", stderr.String())
	}
}

func TestUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"frobnicate"}, &stdout, &stderr, nil, nil); code == 0 {
		t.Fatal("exit code = 0, want non-zero")
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "usage") {
		t.Fatalf("stderr = %q, want usage", stderr.String())
	}
}

func TestProbeRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"invalid hostname", []string{"probe", "127.0.0.1"}},
		{"invalid hostname underscore", []string{"probe", "under_score.example.com"}},
		{"invalid port high", []string{"probe", "app.example.com", "--port", "70000"}},
		{"invalid port negative", []string{"probe", "app.example.com", "--port", "-1"}},
		{"missing hostname", []string{"probe"}},
		{"too many hostnames", []string{"probe", "app.example.com", "other.example.com"}},
		{"bad flag", []string{"probe", "app.example.com", "--bogus"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tt.args, &stdout, &stderr, nil, nil); code == 0 {
				t.Fatal("exit code = 0, want non-zero")
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdout.String())
			}
			if stderr.Len() == 0 {
				t.Fatal("stderr is empty, want a short message")
			}
		})
	}
}

func TestProbeRejectsNonPositiveTimeout(t *testing.T) {
	prober := tlsprobe.NewProber(tlsprobe.Prober{Resolver: staticResolver{}})

	var stdout, stderr bytes.Buffer
	if code := run([]string{"probe", "app.example.com", "--timeout", "0s"}, &stdout, &stderr, prober, nil); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if stderr.Len() == 0 {
		t.Fatal("stderr is empty, want a short message")
	}
}

func TestProbePrintsResponseJSON(t *testing.T) {
	var dialed string
	prober := tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: staticResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = addr
			return nil, errors.New("synthetic dial failure")
		},
	})

	var stdout, stderr bytes.Buffer
	if code := run([]string{"probe", "app.example.com"}, &stdout, &stderr, prober, nil); code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr %q)", code, stderr.String())
	}
	if dialed != "1.1.1.1:443" {
		t.Fatalf("dialed = %q, want pinned default-port address", dialed)
	}

	var resp tlsprobe.ProbeResponse
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		t.Fatalf("stdout is not ProbeResponse JSON: %v (%q)", err, stdout.String())
	}
	if resp.Hostname != "app.example.com" || resp.Port != 443 {
		t.Fatalf("identity = %q/%d", resp.Hostname, resp.Port)
	}
	if len(resp.IPs) != 1 || resp.IPs[0].IP != "1.1.1.1" {
		t.Fatalf("IPs = %+v", resp.IPs)
	}
	if resp.IPs[0].Error != tlsprobe.ErrDialFailed {
		t.Fatalf("IP error = %q, want %q", resp.IPs[0].Error, tlsprobe.ErrDialFailed)
	}
}

func TestProbeAcceptsFlagsBeforeAndAfterHostname(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"flags after hostname", []string{"probe", "app.example.com", "--port", "8443"}, "1.1.1.1:8443"},
		{"flags before hostname", []string{"probe", "--port", "8443", "app.example.com"}, "1.1.1.1:8443"},
		{"equals form", []string{"probe", "app.example.com", "--port=8443"}, "1.1.1.1:8443"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var dialed string
			prober := tlsprobe.NewProber(tlsprobe.Prober{
				Resolver: staticResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					dialed = addr
					return nil, errors.New("synthetic dial failure")
				},
			})

			var stdout, stderr bytes.Buffer
			if code := run(tt.args, &stdout, &stderr, prober, nil); code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr %q)", code, stderr.String())
			}
			if dialed != tt.want {
				t.Fatalf("dialed = %q, want %q", dialed, tt.want)
			}
		})
	}
}

func TestPSEStub(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"pse"}, &stdout, &stderr, nil, nil); code == 0 {
		t.Fatal("exit code = 0, want non-zero")
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "not implemented (Week 9)") {
		t.Fatalf("stderr = %q, want Week 9 message", stderr.String())
	}
}

func TestSAMLUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"saml"}, &stdout, &stderr, nil, nil); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "usage") {
		t.Fatalf("stderr = %q, want usage", stderr.String())
	}
}

func TestSAMLRejectsNonPositiveTimeout(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"saml", "https://metadata.example.com", "--timeout", "0s"}, &stdout, &stderr, nil, nil); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
}

func TestSAMLPrintsBoundedError(t *testing.T) {
	client := &saml.Client{Resolver: staticResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"saml", "https://metadata.example.com"}, &stdout, &stderr, nil, client); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "no_public_address") {
		t.Fatalf("stderr = %q, want no_public_address category", stderr.String())
	}
}

// newUntrustedLoopback starts a loopback TLS server presenting a self-signed
// certificate for hostname, and returns a prober that resolves hostname to a
// public-looking IP but dials the loopback listener. The served certificate is
// therefore hostname-valid but chain-invalid.
func newUntrustedLoopback(t *testing.T, hostname string) *tlsprobe.Prober {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: hostname},
		DNSNames:     []string{hostname},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_ = conn.(*tls.Conn).Handshake()
		_ = conn.Close()
	}()

	addr := ln.Addr().String()
	return tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: staticResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	})
}

func TestProbeRenewalFlagClassifies(t *testing.T) {
	prober := newUntrustedLoopback(t, "app.example.com")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"probe", "app.example.com", "--renewal"}, &stdout, &stderr, prober, nil); code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr %q)", code, stderr.String())
	}

	var out struct {
		tlsprobe.ProbeResponse
		Renewal struct {
			Status string `json:"status"`
			State  string `json:"state"`
			Reason string `json:"reason"`
			CertID string `json:"certId"`
		} `json:"renewal"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("stdout is not probe JSON: %v (%q)", err, stdout.String())
	}
	if out.Hostname != "app.example.com" || out.Port != 443 {
		t.Fatalf("identity = %q/%d", out.Hostname, out.Port)
	}
	if out.Renewal.Status != "classified" || out.Renewal.State != "chain-broken" || out.Renewal.Reason != "chain-invalid" {
		t.Fatalf("renewal = %+v, want classified chain-broken/chain-invalid", out.Renewal)
	}
	if out.Renewal.CertID == "" {
		t.Fatal("renewal.certId is empty, want the served certificate id")
	}
}

func TestProbeWithoutRenewalFlagOmitsRenewal(t *testing.T) {
	prober := newUntrustedLoopback(t, "app.example.com")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"probe", "app.example.com"}, &stdout, &stderr, prober, nil); code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr %q)", code, stderr.String())
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(stdout.Bytes(), &fields); err != nil {
		t.Fatalf("stdout is not JSON: %v", err)
	}
	if _, ok := fields["renewal"]; ok {
		t.Fatal("renewal field present without --renewal")
	}
}

func TestProbeRenewalNoEvidence(t *testing.T) {
	prober := tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: staticResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("synthetic dial failure")
		},
	})
	var stdout, stderr bytes.Buffer
	if code := run([]string{"probe", "app.example.com", "--renewal"}, &stdout, &stderr, prober, nil); code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr %q)", code, stderr.String())
	}
	var out struct {
		Renewal struct {
			Status string `json:"status"`
			Reason string `json:"reason"`
		} `json:"renewal"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("stdout is not JSON: %v", err)
	}
	if out.Renewal.Status != "no-evidence" || out.Renewal.Reason != "no-usable-observation" {
		t.Fatalf("renewal = %+v, want no-evidence/no-usable-observation", out.Renewal)
	}
}
