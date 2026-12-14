package audit

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

type routeDialer struct {
	targets map[string]string // fake public IP -> loopback listener addr
}

func (d routeDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	ip, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if realAddr, ok := d.targets[ip]; ok {
		return (&net.Dialer{}).DialContext(ctx, "tcp", realAddr)
	}
	return nil, errors.New("unexpected dial address")
}

type mapResolver map[string][]netip.Addr

func (m mapResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	addrs, ok := m[host]
	if !ok {
		return nil, errors.New("not found")
	}
	return addrs, nil
}

type stubCT struct {
	calls atomic.Int32
	certs []CTCert
	prov  string
	err   error
}

func (s *stubCT) Fetch(ctx context.Context, hostname string) ([]CTCert, string, error) {
	s.calls.Add(1)
	if s.err != nil {
		return nil, "", s.err
	}
	return s.certs, s.prov, nil
}

type certSpec struct {
	names     []string
	issuerOrg string
	issuerCN  string
	notBefore time.Time
	notAfter  time.Time
	serial    int64
}

func startMockTLSServer(t *testing.T, rootPool *x509.CertPool, spec certSpec) (addr string, serialHex string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1000 + spec.serial),
		Subject: pkix.Name{
			CommonName:   spec.issuerCN,
			Organization: []string{spec.issuerOrg},
		},
		NotBefore:             spec.notBefore.Add(-365 * 24 * time.Hour),
		NotAfter:              spec.notAfter.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	if rootPool != nil {
		rootPool.AddCert(caCert)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serialBig := big.NewInt(spec.serial)
	leafTmpl := &x509.Certificate{
		SerialNumber:          serialBig,
		Subject:               pkix.Name{CommonName: spec.names[0]},
		DNSNames:              spec.names,
		NotBefore:             spec.notBefore,
		NotAfter:              spec.notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()

	rawSerial := serialBig.Bytes()
	if len(rawSerial) == 0 {
		rawSerial = []byte{0}
	}
	return ln.Addr().String(), hex.EncodeToString(rawSerial)
}

func TestAuditStatesAndCTCorrelation(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	nb := now.Add(-15 * 24 * time.Hour)
	na := now.Add(75 * 24 * time.Hour)

	pool := x509.NewCertPool()
	routes := routeDialer{targets: map[string]string{}}
	addr1, serialHex := startMockTLSServer(t, pool, certSpec{
		names:     []string{"healthy.contoso.com"},
		issuerOrg: "Let's Encrypt",
		issuerCN:  "E6",
		notBefore: nb,
		notAfter:  na,
		serial:    0x44aa,
	})
	routes.targets["1.1.1.1"] = addr1

	// Matching CT record for healthy.contoso.com MUST NOT trigger issued-not-deployed,
	// while older history raises Day-1 readiness from insufficient to scored ready.
	ctHealthy := &stubCT{
		prov: "certspotter",
		certs: []CTCert{
			{
				Names:     []string{"healthy.contoso.com"},
				Issuer:    "CN=E6, O=Let's Encrypt, C=US",
				Serial:    "00" + serialHex,
				NotBefore: nb.Format("2006-01-02T15:04:05Z"),
				NotAfter:  na.Format("2006-01-02T15:04:05Z"),
				SeenAt:    nb.Add(time.Minute).Format("2006-01-02T15:04:05Z"),
				Provider:  "certspotter",
			},
			{
				Names:     []string{"healthy.contoso.com"},
				Issuer:    "CN=E6, O=Let's Encrypt, C=US",
				Serial:    "3311",
				NotBefore: nb.Add(-60 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
				NotAfter:  na.Add(-60 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
				SeenAt:    nb.Add(-60 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
				Provider:  "certspotter",
			},
			{
				Names:     []string{"healthy.contoso.com"},
				Issuer:    "CN=E6, O=Let's Encrypt, C=US",
				Serial:    "2200",
				NotBefore: nb.Add(-120 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
				NotAfter:  na.Add(-120 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
				SeenAt:    nb.Add(-120 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
				Provider:  "certspotter",
			},
		},
	}

	prober := tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: mapResolver{
			"healthy.contoso.com": {netip.MustParseAddr("1.1.1.1")},
		},
		DialContext: routes.dial,
		RootCAs:     pool,
		Now:         func() time.Time { return now },
	})

	rep := Run(context.Background(), []Target{{Hostname: "healthy.contoso.com", Port: 443}}, Options{
		Prober: prober,
		CT:     ctHealthy,
		Now:    func() time.Time { return now },
	})
	if len(rep.Results) != 1 {
		t.Fatalf("results=%d, want 1", len(rep.Results))
	}
	r := rep.Results[0]
	if r.Status != "ok" || r.State != "healthy" || r.Severity != "ok" {
		t.Fatalf("healthy result=%+v", r)
	}
	if r.CTStatus != "ok" || r.CTMatched != 3 {
		t.Fatalf("ct=%s/%d, want ok/3", r.CTStatus, r.CTMatched)
	}
	if r.Readiness == nil || r.Readiness.Status != "scored" || *r.Readiness.Score != 100 || *r.Readiness.Band != BandReady {
		t.Fatalf("readiness=%+v, want scored 100 ready", r.Readiness)
	}

	// Newer unserved CT cert > 48h old -> issued-not-deployed warning.
	ctPending := &stubCT{
		prov: "crt.sh",
		certs: []CTCert{
			{
				Names:     []string{"healthy.contoso.com"},
				Issuer:    "CN=E6, O=Let's Encrypt, C=US",
				Serial:    "9999",
				NotBefore: now.Add(-72 * time.Hour).Format("2006-01-02T15:04:05Z"),
				NotAfter:  now.Add(87 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
				SeenAt:    now.Add(-72 * time.Hour).Format("2006-01-02T15:04:05Z"),
				Provider:  "crt.sh",
			},
		},
	}
	repPending := Run(context.Background(), []Target{{Hostname: "healthy.contoso.com", Port: 443}}, Options{
		Prober: prober,
		CT:     ctPending,
		Now:    func() time.Time { return now },
	})
	if got := repPending.Results[0]; got.State != "issued-not-deployed" || got.Severity != "warning" {
		t.Fatalf("pending=%+v, want issued-not-deployed warning", got)
	}

	// Partial deploy across two IPs serving distinct certs -> partial-deploy warning.
	addr2a, _ := startMockTLSServer(t, pool, certSpec{
		names:     []string{"split.contoso.com"},
		issuerOrg: "Let's Encrypt",
		issuerCN:  "E6",
		notBefore: nb,
		notAfter:  na,
		serial:    0x5001,
	})
	addr2b, _ := startMockTLSServer(t, pool, certSpec{
		names:     []string{"split.contoso.com"},
		issuerOrg: "Let's Encrypt",
		issuerCN:  "E6",
		notBefore: nb.Add(24 * time.Hour),
		notAfter:  na.Add(24 * time.Hour),
		serial:    0x5002,
	})
	routes.targets["8.8.8.8"] = addr2a
	routes.targets["8.8.4.4"] = addr2b
	splitProber := tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: mapResolver{
			"split.contoso.com": {netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("8.8.4.4")},
		},
		DialContext: routes.dial,
		RootCAs:     pool,
		Now:         func() time.Time { return now },
	})
	repSplit := Run(context.Background(), []Target{{Hostname: "split.contoso.com", Port: 443}}, Options{
		Prober:    splitProber,
		DisableCT: true,
		Now:       func() time.Time { return now },
	})
	if got := repSplit.Results[0]; got.State != "partial-deploy" || got.Severity != "warning" || got.ObservedIPs != 2 {
		t.Fatalf("split=%+v, want partial-deploy warning ips=2", got)
	}

	// Expired / untrusted / mismatched hostname -> critical.
	addrExp, _ := startMockTLSServer(t, pool, certSpec{
		names:     []string{"bad.contoso.com"},
		issuerOrg: "Manual CA",
		issuerCN:  "Manual",
		notBefore: now.Add(-100 * 24 * time.Hour),
		notAfter:  now.Add(-24 * time.Hour),
		serial:    0x6001,
	})
	routes.targets["9.9.9.9"] = addrExp
	badProber := tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: mapResolver{
			"bad.contoso.com": {netip.MustParseAddr("9.9.9.9")},
		},
		DialContext: routes.dial,
		RootCAs:     pool,
		Now:         func() time.Time { return now },
	})
	repBad := Run(context.Background(), []Target{{Hostname: "bad.contoso.com", Port: 443}}, Options{
		Prober:    badProber,
		DisableCT: true,
		Now:       func() time.Time { return now },
	})
	if got := repBad.Results[0]; got.State != "expired" || got.Severity != "critical" {
		t.Fatalf("bad=%+v, want expired critical", got)
	}
}

func TestAuditPrivateTargetNeverTouchesCTAndSanitizesTable(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	pool := x509.NewCertPool()
	routes := routeDialer{targets: map[string]string{}}
	// Hostile ANSI sequence and bidi override rune inside issuer organization must be stripped in table output.
	addr, _ := startMockTLSServer(t, pool, certSpec{
		names:     []string{"intranet.internal"},
		issuerOrg: "\x1b[31mCorp\u202e\x07CA\x1b[0m",
		issuerCN:  "Intranet",
		notBefore: now.Add(-10 * 24 * time.Hour),
		notAfter:  now.Add(80 * 24 * time.Hour),
		serial:    0x7001,
	})
	routes.targets["10.0.0.15"] = addr

	ct := &stubCT{}
	prober := tlsprobe.NewProber(tlsprobe.Prober{
		AllowPrivateIPs: true,
		Resolver: mapResolver{
			"intranet.internal": {netip.MustParseAddr("10.0.0.15")},
		},
		DialContext: routes.dial,
		RootCAs:     pool,
		Now:         func() time.Time { return now },
	})

	rep := Run(context.Background(), []Target{{Hostname: "intranet.internal", Port: 443}}, Options{
		Prober:       prober,
		CT:           ct,
		AllowPrivate: true,
		Now:          func() time.Time { return now },
	})
	if ct.calls.Load() != 0 {
		t.Fatalf("CT fetcher called %d times on private target, want 0", ct.calls.Load())
	}
	if rep.Results[0].CTStatus != "skipped-private" {
		t.Fatalf("ctStatus=%q, want skipped-private", rep.Results[0].CTStatus)
	}

	var buf bytes.Buffer
	if err := WriteTable(&buf, rep); err != nil {
		t.Fatalf("WriteTable error: %v", err)
	}
	table := buf.String()
	if strings.Contains(table, "\x1b") || strings.Contains(table, "\x07") || strings.ContainsRune(table, '\u202e') {
		t.Fatalf("table contains raw ANSI/control/bidi escape: %q", table)
	}
	if !strings.Contains(table, "CorpCA") {
		t.Fatalf("table=%q, want sanitized issuer text CorpCA", table)
	}
}

func TestParseTargetsAndExitPolicy(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts.txt")
	content := "# comment\n\nApp.Contoso.com\napi.fabrikam.org:8443\napp.contoso.com\n"
	if err := os.WriteFile(hostsFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	targets, err := ParseTargets([]string{"mail.northwind.net"}, hostsFile, 443, false)
	if err != nil {
		t.Fatalf("ParseTargets error: %v", err)
	}
	if len(targets) != 3 || targets[0].Hostname != "mail.northwind.net" || targets[2].Port != 8443 {
		t.Fatalf("targets=%+v", targets)
	}

	// Disallowed port rejected.
	if _, err := ParseTargets([]string{"app.contoso.com:80"}, "", 443, false); err == nil {
		t.Fatal("expected disallowed port error")
	}
	// Reserved .internal rejected without allowPrivate.
	if _, err := ParseTargets([]string{"db.internal"}, "", 443, false); err == nil {
		t.Fatal("expected error for .internal without allowPrivate")
	}
	// Oversized target file rejected.
	bigFile := filepath.Join(dir, "big.txt")
	if err := os.WriteFile(bigFile, bytes.Repeat([]byte("a"), MaxTargetFileBytes+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseTargets(nil, bigFile, 443, false); err == nil {
		t.Fatal("expected error for oversized target file")
	}

	rep := Report{Summary: Summary{Total: 3, Warning: 1, Info: 1, OK: 1}}
	for _, tc := range []struct {
		failOn string
		want   bool
	}{
		{"none", false},
		{"critical", false},
		{"warning", true},
		{"all", true},
	} {
		got, err := ShouldFail(rep, tc.failOn)
		if err != nil || got != tc.want {
			t.Fatalf("ShouldFail(%q)=(%v,%v), want %v", tc.failOn, got, err, tc.want)
		}
	}
}

func TestRunPartialIPProbeFailureEscalatesWarning(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	pool := x509.NewCertPool()
	routes := routeDialer{targets: map[string]string{}}
	addrHealthy, serialHealthy := startMockTLSServer(t, pool, certSpec{
		names:     []string{"partial.contoso.com"},
		issuerOrg: "Let's Encrypt",
		issuerCN:  "E6",
		notBefore: now.Add(-10 * 24 * time.Hour),
		notAfter:  now.Add(80 * 24 * time.Hour),
		serial:    0x6101,
	})
	routes.targets["1.1.1.1"] = addrHealthy

	prober := tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: mapResolver{
			"partial.contoso.com": {netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")},
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			ip, _, _ := net.SplitHostPort(addr)
			if ip == "8.8.8.8" {
				return nil, context.DeadlineExceeded
			}
			return routes.dial(ctx, network, addr)
		},
		RootCAs: pool,
		Now:     func() time.Time { return now },
	})
	ct := &stubCT{
		prov: "certspotter",
		certs: []CTCert{{
			Names:     []string{"partial.contoso.com"},
			Issuer:    "CN=E6, O=Let's Encrypt, C=US",
			Serial:    serialHealthy,
			NotBefore: now.Add(-10 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
			NotAfter:  now.Add(80 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
			SeenAt:    now.Add(-10 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
			Provider:  "certspotter",
		}},
	}

	rep := Run(context.Background(), []Target{{Hostname: "partial.contoso.com", Port: 443}}, Options{
		Prober: prober,
		CT:     ct,
		Now:    func() time.Time { return now },
	})
	if rep.Summary.Total != 1 || rep.Summary.Warning != 1 || rep.Summary.OK != 0 || rep.Summary.Errors != 1 {
		t.Fatalf("summary=%+v, want Warning=1 OK=0 Errors=1", rep.Summary)
	}
	got := rep.Results[0]
	if got.Status != "partial" || got.Error != "partial_probe_failure" || got.Severity != "warning" {
		t.Fatalf("result=%+v, want partial / partial_probe_failure / warning", got)
	}
	if got.ObservedIPs != 1 || got.FailedIPs != 1 || len(got.IPFailures) != 1 || got.IPFailures[0].IP != "8.8.8.8" {
		t.Fatalf("ip breakdown=%+v, want ObservedIPs=1 FailedIPs=1 failure on 8.8.8.8", got)
	}
	failWarn, err := ShouldFail(rep, "warning")
	if err != nil || !failWarn {
		t.Fatalf("ShouldFail(warning)=(%v,%v), want true", failWarn, err)
	}
	failNone, err := ShouldFail(rep, "none")
	if err != nil || failNone {
		t.Fatalf("ShouldFail(none)=(%v,%v), want false", failNone, err)
	}

	var buf bytes.Buffer
	if err := WriteTable(&buf, rep); err != nil {
		t.Fatalf("WriteTable error: %v", err)
	}
	table := buf.String()
	if !strings.Contains(table, "(partial)") || !strings.Contains(table, "1/2 (1 err)") {
		t.Fatalf("table=%q, want (partial) and 1/2 (1 err)", table)
	}
}

func TestRunCTWithoutSerialMatchesLiveCertWithoutInflatingReadiness(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	pool := x509.NewCertPool()
	routes := routeDialer{targets: map[string]string{}}
	nb := now.Add(-10 * 24 * time.Hour)
	na := now.Add(80 * 24 * time.Hour)
	addrLive, _ := startMockTLSServer(t, pool, certSpec{
		names:     []string{"serialess.contoso.com"},
		issuerOrg: "Let's Encrypt",
		issuerCN:  "E6",
		notBefore: nb,
		notAfter:  na,
		serial:    0x6201,
	})
	routes.targets["1.1.1.1"] = addrLive

	prober := tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: mapResolver{
			"serialess.contoso.com": {netip.MustParseAddr("1.1.1.1")},
		},
		DialContext: routes.dial,
		RootCAs:     pool,
		Now:         func() time.Time { return now },
	})

	probeResp, err := prober.Probe(context.Background(), "serialess.contoso.com", 443, 2*time.Second)
	if err != nil || len(probeResp.IPs) != 1 || probeResp.IPs[0].CertID == "" {
		t.Fatalf("probe=(%+v, %v), want 1 probed IP with CertID", probeResp, err)
	}
	liveCertID := probeResp.IPs[0].CertID
	var liveTBS string
	for _, c := range probeResp.Certs {
		if c.ID == liveCertID {
			liveTBS = c.TBSSHA256
			break
		}
	}
	if len(liveTBS) != 64 {
		t.Fatalf("liveTBS=%q, want 64-hex canonical TBS digest", liveTBS)
	}

	priorCT := CTCert{
		Names:     []string{"serialess.contoso.com"},
		Issuer:    "CN=E6, O=Let's Encrypt, C=US",
		Serial:    "6199",
		NotBefore: now.Add(-100 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
		NotAfter:  now.Add(-5 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
		SeenAt:    now.Add(-100 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
		Provider:  "certspotter",
	}

	t.Run("tbs_sha256 only matches live by canonical TBS without extra history", func(t *testing.T) {
		ct := &stubCT{
			prov: "certspotter",
			certs: []CTCert{
				{
					Names:     []string{"serialess.contoso.com"},
					Issuer:    "CN=E6, O=Let's Encrypt, C=US",
					TBSSHA256: liveTBS,
					NotBefore: nb.Format("2006-01-02T15:04:05Z"),
					NotAfter:  na.Format("2006-01-02T15:04:05Z"),
					SeenAt:    nb.Format("2006-01-02T15:04:05Z"),
					Provider:  "certspotter",
				},
				priorCT,
			},
		}
		rep := Run(context.Background(), []Target{{Hostname: "serialess.contoso.com", Port: 443}}, Options{
			Prober: prober,
			CT:     ct,
			Now:    func() time.Time { return now },
		})
		got := rep.Results[0]
		if got.State != "healthy" || got.Readiness == nil {
			t.Fatalf("got=%+v, want healthy with readiness", got)
		}
		if got.Readiness.Status != "insufficient-evidence" || got.Readiness.Score != nil || got.Readiness.RenewalsObserved != 1 {
			t.Fatalf("readiness=%+v, want insufficient-evidence with Score=nil and RenewalsObserved=1", got.Readiness)
		}
	})

	t.Run("cert_sha256 matching live CertID matches live without extra history", func(t *testing.T) {
		ct := &stubCT{
			prov: "certspotter",
			certs: []CTCert{
				{
					Names:      []string{"serialess.contoso.com"},
					Issuer:     "CN=E6, O=Let's Encrypt, C=US",
					CertSHA256: liveCertID,
					NotBefore:  nb.Format("2006-01-02T15:04:05Z"),
					NotAfter:   na.Format("2006-01-02T15:04:05Z"),
					SeenAt:     nb.Format("2006-01-02T15:04:05Z"),
					Provider:   "certspotter",
				},
				priorCT,
			},
		}
		rep := Run(context.Background(), []Target{{Hostname: "serialess.contoso.com", Port: 443}}, Options{
			Prober: prober,
			CT:     ct,
			Now:    func() time.Time { return now },
		})
		got := rep.Results[0]
		if got.State != "healthy" || got.Readiness == nil {
			t.Fatalf("got=%+v, want healthy with readiness", got)
		}
		if got.Readiness.Status != "insufficient-evidence" || got.Readiness.Score != nil || got.Readiness.RenewalsObserved != 1 {
			t.Fatalf("readiness=%+v, want insufficient-evidence with Score=nil and RenewalsObserved=1", got.Readiness)
		}
	})

	t.Run("different cert_sha256 for newer renewal still detects issued-not-deployed", func(t *testing.T) {
		nbNew := now.Add(-72 * time.Hour)
		naNew := now.Add(87 * 24 * time.Hour)
		ct := &stubCT{
			prov: "certspotter",
			certs: []CTCert{
				{
					Names:      []string{"serialess.contoso.com"},
					Issuer:     "CN=E6, O=Let's Encrypt, C=US",
					CertSHA256: strings.Repeat("d4", 32),
					NotBefore:  nbNew.Format("2006-01-02T15:04:05Z"),
					NotAfter:   naNew.Format("2006-01-02T15:04:05Z"),
					SeenAt:     nbNew.Format("2006-01-02T15:04:05Z"),
					Provider:   "certspotter",
				},
				{
					Names:      []string{"serialess.contoso.com"},
					Issuer:     "CN=E6, O=Let's Encrypt, C=US",
					CertSHA256: liveCertID,
					NotBefore:  nb.Format("2006-01-02T15:04:05Z"),
					NotAfter:   na.Format("2006-01-02T15:04:05Z"),
					SeenAt:     nb.Format("2006-01-02T15:04:05Z"),
					Provider:   "certspotter",
				},
			},
		}
		rep := Run(context.Background(), []Target{{Hostname: "serialess.contoso.com", Port: 443}}, Options{
			Prober: prober,
			CT:     ct,
			Now:    func() time.Time { return now },
		})
		got := rep.Results[0]
		if got.State != "issued-not-deployed" || got.Severity != "warning" {
			t.Fatalf("got=%+v, want issued-not-deployed warning", got)
		}
	})
}

func TestAuditSplitHorizonPrivateIPBeyondMaxIPsCapSkipsCT(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	nb := now.Add(-10 * 24 * time.Hour)
	na := now.Add(80 * 24 * time.Hour)

	t.Run("private IPv4 and ULA IPv6 beyond 16-IP cap skip CT", func(t *testing.T) {
		pool := x509.NewCertPool()
		routes := routeDialer{targets: map[string]string{}}
		addr, _ := startMockTLSServer(t, pool, certSpec{
			names:     []string{"split.contoso.com"},
			issuerOrg: "Let's Encrypt",
			issuerCN:  "E6",
			notBefore: nb,
			notAfter:  na,
			serial:    0x7101,
		})
		addrs := make([]netip.Addr, 0, 18)
		for i := 1; i <= 16; i++ {
			ip := netip.AddrFrom4([4]byte{1, 1, 1, byte(i)})
			addrs = append(addrs, ip)
			routes.targets[ip.String()] = addr
		}
		// Both non-public addresses sort after 1.1.1.1..1.1.1.16 and past MaxIPs=16.
		addrs = append(addrs,
			netip.MustParseAddr("192.168.10.20"),
			netip.MustParseAddr("fd00::1"),
		)

		ct := &stubCT{}
		prober := tlsprobe.NewProber(tlsprobe.Prober{
			Resolver: mapResolver{
				"split.contoso.com": addrs,
			},
			DialContext: routes.dial,
			RootCAs:     pool,
			Now:         func() time.Time { return now },
		})

		rep := Run(context.Background(), []Target{{Hostname: "split.contoso.com", Port: 443}}, Options{
			Prober: prober,
			CT:     ct,
			Now:    func() time.Time { return now },
		})
		got := rep.Results[0]
		if got.ObservedIPs != 16 {
			t.Fatalf("ObservedIPs=%d, want 16 (truncated by tlsprobe)", got.ObservedIPs)
		}
		if got.CTStatus != "skipped-private" {
			t.Fatalf("CTStatus=%q, want skipped-private", got.CTStatus)
		}
		if ct.calls.Load() != 0 {
			t.Fatalf("CT fetcher called %d times, want 0 when untruncated DNS includes private IP", ct.calls.Load())
		}
	})

	t.Run("17 public IPs beyond 16-IP cap still run CT", func(t *testing.T) {
		pool := x509.NewCertPool()
		routes := routeDialer{targets: map[string]string{}}
		addr, serialHex := startMockTLSServer(t, pool, certSpec{
			names:     []string{"cdn.contoso.com"},
			issuerOrg: "Let's Encrypt",
			issuerCN:  "E6",
			notBefore: nb,
			notAfter:  na,
			serial:    0x7102,
		})
		addrs := make([]netip.Addr, 0, 17)
		for i := 1; i <= 17; i++ {
			ip := netip.AddrFrom4([4]byte{1, 1, 1, byte(i)})
			addrs = append(addrs, ip)
			routes.targets[ip.String()] = addr
		}

		ct := &stubCT{
			prov: "certspotter",
			certs: []CTCert{{
				Names:     []string{"cdn.contoso.com"},
				Issuer:    "CN=E6, O=Let's Encrypt, C=US",
				Serial:    serialHex,
				NotBefore: nb.Format("2006-01-02T15:04:05Z"),
				NotAfter:  na.Format("2006-01-02T15:04:05Z"),
				SeenAt:    nb.Format("2006-01-02T15:04:05Z"),
				Provider:  "certspotter",
			}},
		}
		prober := tlsprobe.NewProber(tlsprobe.Prober{
			Resolver: mapResolver{
				"cdn.contoso.com": addrs,
			},
			DialContext: routes.dial,
			RootCAs:     pool,
			Now:         func() time.Time { return now },
		})

		rep := Run(context.Background(), []Target{{Hostname: "cdn.contoso.com", Port: 443}}, Options{
			Prober: prober,
			CT:     ct,
			Now:    func() time.Time { return now },
		})
		got := rep.Results[0]
		if got.ObservedIPs != 16 {
			t.Fatalf("ObservedIPs=%d, want 16", got.ObservedIPs)
		}
		if got.CTStatus != "ok" || ct.calls.Load() != 1 {
			t.Fatalf("CTStatus=%q calls=%d, want ok / 1", got.CTStatus, ct.calls.Load())
		}
	})
}

func TestRunMixedSerialAndSerialLessCTIssuanceDoesNotInflateReadiness(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	nb := now.Add(-10 * 24 * time.Hour)
	na := now.Add(80 * 24 * time.Hour)

	pool := x509.NewCertPool()
	routes := routeDialer{targets: map[string]string{}}
	addr, liveSerial := startMockTLSServer(t, pool, certSpec{
		names:     []string{"mixed.contoso.com"},
		issuerOrg: "Let's Encrypt",
		issuerCN:  "E6",
		notBefore: nb,
		notAfter:  na,
		serial:    0x7201,
	})
	routes.targets["1.1.1.1"] = addr

	prober := tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: mapResolver{
			"mixed.contoso.com": {netip.MustParseAddr("1.1.1.1")},
		},
		DialContext: routes.dial,
		RootCAs:     pool,
		Now:         func() time.Time { return now },
	})

	priorNB := now.Add(-100 * 24 * time.Hour).Format("2006-01-02T15:04:05Z")
	priorNA := now.Add(-5 * 24 * time.Hour).Format("2006-01-02T15:04:05Z")
	priorSeen := now.Add(-100 * 24 * time.Hour).Format("2006-01-02T15:04:05Z")
	tbsHash := strings.Repeat("e5", 32)
	certHash := strings.Repeat("f6", 32)

	t.Run("parsed Certspotter mixed precert and leaf", func(t *testing.T) {
		raw := []byte(`[
		  {
		    "dns_names": ["mixed.contoso.com"],
		    "not_before": "` + priorNB + `",
		    "not_after": "` + priorNA + `",
		    "seen_at": "` + priorSeen + `",
		    "serial_number": "4001",
		    "tbs_sha256": "` + tbsHash + `",
		    "issuer": {"name": "CN=E6, O=Let's Encrypt, C=US"}
		  },
		  {
		    "dns_names": ["mixed.contoso.com"],
		    "not_before": "` + priorNB + `",
		    "not_after": "` + priorNA + `",
		    "seen_at": "` + priorSeen + `",
		    "tbs_sha256": "` + tbsHash + `",
		    "cert_sha256": "` + certHash + `",
		    "issuer": {"name": "CN=E6, O=Let's Encrypt, C=US"}
		  },
		  {
		    "dns_names": ["mixed.contoso.com"],
		    "not_before": "` + nb.Format("2006-01-02T15:04:05Z") + `",
		    "not_after": "` + na.Format("2006-01-02T15:04:05Z") + `",
		    "seen_at": "` + nb.Format("2006-01-02T15:04:05Z") + `",
		    "serial_number": "` + liveSerial + `",
		    "issuer": {"name": "CN=E6, O=Let's Encrypt, C=US"}
		  }
		]`)
		parsed, err := ParseCertSpotterJSON(raw, "mixed.contoso.com")
		if err != nil {
			t.Fatalf("ParseCertSpotterJSON error: %v", err)
		}
		rep := Run(context.Background(), []Target{{Hostname: "mixed.contoso.com", Port: 443}}, Options{
			Prober: prober,
			CT:     &stubCT{prov: "certspotter", certs: parsed},
			Now:    func() time.Time { return now },
		})
		got := rep.Results[0]
		if got.State != "healthy" || got.Readiness == nil {
			t.Fatalf("got=%+v, want healthy with readiness", got)
		}
		if got.Readiness.Status != "insufficient-evidence" || got.Readiness.Score != nil || got.Readiness.RenewalsObserved != 1 {
			t.Fatalf("readiness=%+v, want insufficient-evidence with Score=nil and RenewalsObserved=1", got.Readiness)
		}
	})

	t.Run("raw un-deduped CTFetcher mixed precert and leaf", func(t *testing.T) {
		ct := &stubCT{
			prov: "certspotter",
			certs: []CTCert{
				{
					Names:     []string{"mixed.contoso.com"},
					Issuer:    "CN=E6, O=Let's Encrypt, C=US",
					Serial:    "4001",
					TBSSHA256: tbsHash,
					NotBefore: priorNB,
					NotAfter:  priorNA,
					SeenAt:    priorSeen,
					Provider:  "certspotter",
				},
				{
					Names:      []string{"mixed.contoso.com"},
					Issuer:     "CN=E6, O=Let's Encrypt, C=US",
					TBSSHA256:  tbsHash,
					CertSHA256: certHash,
					NotBefore:  priorNB,
					NotAfter:   priorNA,
					SeenAt:     priorSeen,
					Provider:   "certspotter",
				},
				{
					Names:     []string{"mixed.contoso.com"},
					Issuer:    "CN=E6, O=Let's Encrypt, C=US",
					Serial:    liveSerial,
					NotBefore: nb.Format("2006-01-02T15:04:05Z"),
					NotAfter:  na.Format("2006-01-02T15:04:05Z"),
					SeenAt:    nb.Format("2006-01-02T15:04:05Z"),
					Provider:  "certspotter",
				},
			},
		}
		rep := Run(context.Background(), []Target{{Hostname: "mixed.contoso.com", Port: 443}}, Options{
			Prober: prober,
			CT:     ct,
			Now:    func() time.Time { return now },
		})
		got := rep.Results[0]
		if got.State != "healthy" || got.Readiness == nil {
			t.Fatalf("got=%+v, want healthy with readiness", got)
		}
		if got.Readiness.Status != "insufficient-evidence" || got.Readiness.Score != nil || got.Readiness.RenewalsObserved != 1 {
			t.Fatalf("readiness=%+v, want insufficient-evidence with Score=nil and RenewalsObserved=1", got.Readiness)
		}
	})
}

func TestRunPrecertOnlyLiveCorrelationAndRekeyedNegativeControl(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	nb := now.Add(-10 * 24 * time.Hour)
	na := now.Add(80 * 24 * time.Hour)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9001),
		Subject:               pkix.Name{CommonName: "E6", Organization: []string{"Let's Encrypt"}},
		NotBefore:             now.Add(-365 * 24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rekeyedKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	precertTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0x7301),
		Subject:               pkix.Name{CommonName: "precert.contoso.com"},
		DNSNames:              []string{"precert.contoso.com"},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3},
			Critical: true,
			Value:    []byte{0x05, 0x00},
		}},
	}
	precertDER, err := x509.CreateCertificate(rand.Reader, precertTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	precert, err := x509.ParseCertificate(precertDER)
	if err != nil {
		t.Fatal(err)
	}
	precertSum := sha256.Sum256(precertDER)
	precertDERHex := hex.EncodeToString(precertSum[:])
	precertTBSHex := tlsprobe.CanonicalTBSSHA256(precert)
	precertPubKeySum := sha256.Sum256(precert.RawSubjectPublicKeyInfo)
	precertPubKeyHex := hex.EncodeToString(precertPubKeySum[:])

	sctPayload, err := asn1.Marshal([]byte("embedded-sct-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0x7301),
		Subject:               pkix.Name{CommonName: "precert.contoso.com"},
		DNSNames:              []string{"precert.contoso.com"},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2},
			Critical: false,
			Value:    sctPayload,
		}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()

	routes := routeDialer{targets: map[string]string{"1.1.1.1": ln.Addr().String()}}
	prober := tlsprobe.NewProber(tlsprobe.Prober{
		Resolver:    mapResolver{"precert.contoso.com": {netip.MustParseAddr("1.1.1.1")}},
		DialContext: routes.dial,
		RootCAs:     pool,
		Now:         func() time.Time { return now },
	})

	probeResp, err := prober.Probe(context.Background(), "precert.contoso.com", 443, 2*time.Second)
	if err != nil || len(probeResp.IPs) != 1 {
		t.Fatalf("probe=(%+v, %v)", probeResp, err)
	}
	var liveMeta tlsprobe.CertMetadata
	for _, c := range probeResp.Certs {
		if c.ID == probeResp.IPs[0].CertID {
			liveMeta = c
			break
		}
	}
	if liveMeta.ID == "" || liveMeta.ID == precertDERHex {
		t.Fatalf("liveMeta.ID=%q vs precertDERHex=%q, want distinct DER hashes", liveMeta.ID, precertDERHex)
	}

	priorCT := CTCert{
		Names:     []string{"precert.contoso.com"},
		Issuer:    "CN=E6, O=Let's Encrypt",
		Serial:    "7299",
		NotBefore: now.Add(-100 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
		NotAfter:  now.Add(-5 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
		SeenAt:    now.Add(-100 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
		Provider:  "certspotter",
	}

	t.Run("serial-less precert-only CT record correlates via tbs_sha256 without inflating readiness", func(t *testing.T) {
		ct := &stubCT{
			prov: "certspotter",
			certs: []CTCert{
				{
					Names:        []string{"precert.contoso.com"},
					Issuer:       "CN=E6, O=Let's Encrypt",
					CertSHA256:   precertDERHex,
					TBSSHA256:    precertTBSHex,
					PubKeySHA256: precertPubKeyHex,
					NotBefore:    nb.Format("2006-01-02T15:04:05Z"),
					NotAfter:     na.Format("2006-01-02T15:04:05Z"),
					SeenAt:       nb.Format("2006-01-02T15:04:05Z"),
					Provider:     "certspotter",
				},
				priorCT,
			},
		}
		rep := Run(context.Background(), []Target{{Hostname: "precert.contoso.com", Port: 443}}, Options{
			Prober: prober,
			CT:     ct,
			Now:    func() time.Time { return now },
		})
		got := rep.Results[0]
		if got.State != "healthy" || got.CTMatched != 2 || got.Readiness == nil {
			t.Fatalf("got=%+v, want healthy with CTMatched=2", got)
		}
		if got.Readiness.RenewalsObserved != 1 || got.Readiness.Status != "insufficient-evidence" || got.Readiness.Score != nil {
			t.Fatalf("readiness=%+v, want RenewalsObserved=1 insufficient-evidence Score=nil", got.Readiness)
		}
	})

	t.Run("precert-only CT record with differing cert_sha256 and matching Serial still correlates", func(t *testing.T) {
		ct := &stubCT{
			prov: "certspotter",
			certs: []CTCert{
				{
					Names:      []string{"precert.contoso.com"},
					Issuer:     "CN=E6, O=Let's Encrypt",
					Serial:     liveMeta.Serial,
					CertSHA256: precertDERHex,
					NotBefore:  nb.Format("2006-01-02T15:04:05Z"),
					NotAfter:   na.Format("2006-01-02T15:04:05Z"),
					SeenAt:     nb.Format("2006-01-02T15:04:05Z"),
					Provider:   "certspotter",
				},
				priorCT,
			},
		}
		rep := Run(context.Background(), []Target{{Hostname: "precert.contoso.com", Port: 443}}, Options{
			Prober: prober,
			CT:     ct,
			Now:    func() time.Time { return now },
		})
		got := rep.Results[0]
		if got.State != "healthy" || got.Readiness == nil || got.Readiness.RenewalsObserved != 1 || got.Readiness.Status != "insufficient-evidence" || got.Readiness.Score != nil {
			t.Fatalf("got=%+v readiness=%+v, want healthy with RenewalsObserved=1 insufficient-evidence", got, got.Readiness)
		}
	})

	t.Run("distinct re-keyed certificate is not conflated with live leaf", func(t *testing.T) {
		rekeyedTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(0x7309),
			Subject:               pkix.Name{CommonName: "precert.contoso.com"},
			DNSNames:              []string{"precert.contoso.com"},
			NotBefore:             nb,
			NotAfter:              na,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}
		rekeyedDER, err := x509.CreateCertificate(rand.Reader, rekeyedTmpl, caCert, &rekeyedKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		rekeyedCert, err := x509.ParseCertificate(rekeyedDER)
		if err != nil {
			t.Fatal(err)
		}
		rkSum := sha256.Sum256(rekeyedDER)
		rkDERHex := hex.EncodeToString(rkSum[:])
		rkTBSHex := tlsprobe.CanonicalTBSSHA256(rekeyedCert)
		rkPubSum := sha256.Sum256(rekeyedCert.RawSubjectPublicKeyInfo)
		rkPubHex := hex.EncodeToString(rkPubSum[:])

		for _, tc := range []struct {
			name string
			ct   CTCert
		}{
			{
				name: "rekeyed with tbs_sha256",
				ct: CTCert{
					Names:        []string{"precert.contoso.com"},
					Issuer:       "CN=E6, O=Let's Encrypt",
					CertSHA256:   rkDERHex,
					TBSSHA256:    rkTBSHex,
					PubKeySHA256: rkPubHex,
					NotBefore:    nb.Format("2006-01-02T15:04:05Z"),
					NotAfter:     na.Format("2006-01-02T15:04:05Z"),
				},
			},
			{
				name: "rekeyed with pubkey_sha256 only",
				ct: CTCert{
					Names:        []string{"precert.contoso.com"},
					Issuer:       "CN=E6, O=Let's Encrypt",
					CertSHA256:   rkDERHex,
					PubKeySHA256: rkPubHex,
					NotBefore:    nb.Format("2006-01-02T15:04:05Z"),
					NotAfter:     na.Format("2006-01-02T15:04:05Z"),
				},
			},
			{
				name: "rekeyed with matching serial and conflicting pubkey_sha256 (empty tbs)",
				ct: CTCert{
					Names:        []string{"precert.contoso.com"},
					Issuer:       "CN=E6, O=Let's Encrypt",
					Serial:       liveMeta.Serial,
					CertSHA256:   rkDERHex,
					PubKeySHA256: rkPubHex,
					NotBefore:    nb.Format("2006-01-02T15:04:05Z"),
					NotAfter:     na.Format("2006-01-02T15:04:05Z"),
				},
			},
		} {
			if matchedID, ok := matchCTToLive(tc.ct, []tlsprobe.CertMetadata{liveMeta}); ok {
				t.Fatalf("%s: unexpectedly matched live leaf %q", tc.name, matchedID)
			}
		}

		// Positive controls: matching serial with empty TBS still matches when SPKI agrees or is empty.
		for _, pos := range []struct {
			name string
			pub  string
		}{
			{"matching pubkey_sha256", precertPubKeyHex},
			{"empty pubkey_sha256", ""},
		} {
			matchedID, ok := matchCTToLive(CTCert{
				Names:        []string{"precert.contoso.com"},
				Issuer:       "CN=E6, O=Let's Encrypt",
				Serial:       liveMeta.Serial,
				CertSHA256:   rkDERHex,
				PubKeySHA256: pos.pub,
				NotBefore:    nb.Format("2006-01-02T15:04:05Z"),
				NotAfter:     na.Format("2006-01-02T15:04:05Z"),
			}, []tlsprobe.CertMetadata{liveMeta})
			if !ok || matchedID != liveMeta.ID {
				t.Fatalf("%s: got (%q, %v), want (%q, true)", pos.name, matchedID, ok, liveMeta.ID)
			}
		}

		// End-to-end audit.Run: conflicting-SPKI record carrying liveMeta.Serial must NOT be suppressed as live.
		repConflict := Run(context.Background(), []Target{{Hostname: "precert.contoso.com", Port: 443}}, Options{
			Prober: prober,
			CT: &stubCT{
				prov: "certspotter",
				certs: []CTCert{
					{
						Names:        []string{"precert.contoso.com"},
						Issuer:       "CN=E6, O=Let's Encrypt",
						Serial:       liveMeta.Serial,
						CertSHA256:   rkDERHex,
						PubKeySHA256: rkPubHex,
						NotBefore:    nb.Format("2006-01-02T15:04:05Z"),
						NotAfter:     na.Format("2006-01-02T15:04:05Z"),
						SeenAt:       nb.Format("2006-01-02T15:04:05Z"),
						Provider:     "certspotter",
					},
					{
						Names:        []string{"precert.contoso.com"},
						Issuer:       "CN=E6, O=Let's Encrypt",
						Serial:       liveMeta.Serial,
						CertSHA256:   precertDERHex,
						PubKeySHA256: precertPubKeyHex,
						NotBefore:    nb.Format("2006-01-02T15:04:05Z"),
						NotAfter:     na.Format("2006-01-02T15:04:05Z"),
						SeenAt:       nb.Format("2006-01-02T15:04:05Z"),
						Provider:     "certspotter",
					},
				},
			},
			Now: func() time.Time { return now },
		})
		if got := repConflict.Results[0]; got.CTMatched != 2 || got.Readiness == nil || got.Readiness.RenewalsObserved != 1 {
			t.Fatalf("serial-present SPKI conflict audit=%+v readiness=%+v, want CTMatched=2 and separate history RenewalsObserved=1", got, got.Readiness)
		}

		nbNew := now.Add(-72 * time.Hour)
		naNew := now.Add(87 * 24 * time.Hour)
		newerTmpl := *rekeyedTmpl
		newerTmpl.NotBefore = nbNew
		newerTmpl.NotAfter = naNew
		newerDER, err := x509.CreateCertificate(rand.Reader, &newerTmpl, caCert, &rekeyedKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		newerCert, err := x509.ParseCertificate(newerDER)
		if err != nil {
			t.Fatal(err)
		}
		newerSum := sha256.Sum256(newerDER)
		newerPubSum := sha256.Sum256(newerCert.RawSubjectPublicKeyInfo)
		ct := &stubCT{
			prov: "certspotter",
			certs: []CTCert{
				{
					Names:        []string{"precert.contoso.com"},
					Issuer:       "CN=E6, O=Let's Encrypt",
					Serial:       liveMeta.Serial,
					CertSHA256:   hex.EncodeToString(newerSum[:]),
					PubKeySHA256: hex.EncodeToString(newerPubSum[:]),
					NotBefore:    nbNew.Format("2006-01-02T15:04:05Z"),
					NotAfter:     naNew.Format("2006-01-02T15:04:05Z"),
					SeenAt:       nbNew.Format("2006-01-02T15:04:05Z"),
					Provider:     "certspotter",
				},
				{
					Names:      []string{"precert.contoso.com"},
					Issuer:     "CN=E6, O=Let's Encrypt",
					CertSHA256: precertDERHex,
					TBSSHA256:  precertTBSHex,
					NotBefore:  nb.Format("2006-01-02T15:04:05Z"),
					NotAfter:   na.Format("2006-01-02T15:04:05Z"),
					SeenAt:     nb.Format("2006-01-02T15:04:05Z"),
					Provider:   "certspotter",
				},
			},
		}
		rep := Run(context.Background(), []Target{{Hostname: "precert.contoso.com", Port: 443}}, Options{
			Prober: prober,
			CT:     ct,
			Now:    func() time.Time { return now },
		})
		if got := rep.Results[0]; got.State != "issued-not-deployed" || got.Severity != "warning" {
			t.Fatalf("got=%+v, want issued-not-deployed warning", got)
		}
	})
}
