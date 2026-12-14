package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

var testNow = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

func fixedNow() time.Time { return testNow }

type fakeResolver struct {
	addrs []netip.Addr
	err   error
	calls int
}

func (r *fakeResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.calls++
	if r.err != nil {
		return nil, r.err
	}
	return r.addrs, nil
}

type certAuthority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func newAuthority(t *testing.T, cn string, parent *certAuthority, serial int64, notBefore, notAfter time.Time) *certAuthority {
	t.Helper()
	key := mustKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          []byte{byte(serial), 0xaa, 0xbb, 0xcc},
	}

	parentCert := tmpl
	var signer any = key
	if parent != nil {
		parentCert = parent.cert
		signer = parent.key
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, &key.PublicKey, signer)
	if err != nil {
		t.Fatalf("create authority certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse authority certificate: %v", err)
	}
	return &certAuthority{cert: cert, key: key, der: der}
}

type leafMaterial struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
}

func newLeaf(t *testing.T, parent *certAuthority, serial int64, dnsNames []string, notBefore, notAfter time.Time, ipSANs []net.IP) leafMaterial {
	t.Helper()
	key := mustKey(t)
	cn := "test leaf"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		DNSNames:              dnsNames,
		IPAddresses:           ipSANs,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          []byte{byte(serial), 0x01, 0x02, 0x03},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent.cert, &key.PublicKey, parent.key)
	if err != nil {
		t.Fatalf("create leaf certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf certificate: %v", err)
	}
	return leafMaterial{cert: cert, key: key, der: der}
}

func tlsCertificate(leaf leafMaterial, chain ...*certAuthority) tls.Certificate {
	certs := [][]byte{leaf.der}
	for _, cert := range chain {
		certs = append(certs, cert.der)
	}
	return tls.Certificate{Certificate: certs, PrivateKey: leaf.key}
}

func rootPool(certs ...*x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	return pool
}

func startTLSServer(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	tlsLn := tls.NewListener(ln, cfg)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tlsConn, ok := c.(*tls.Conn); ok {
					_ = tlsConn.Handshake()
				}
			}(conn)
		}
	}()
	t.Cleanup(func() {
		tlsLn.Close()
		<-done
	})
	return ln.Addr().String()
}

type recordingDialer struct {
	mu      sync.Mutex
	addrs   []string
	targets map[string]string
}

func newRecordingDialer(targets map[string]string) *recordingDialer {
	return &recordingDialer{targets: targets}
}

func (d *recordingDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	target, ok := d.targets[addr]
	d.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("unexpected dial address %q", addr)
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, target)
}

func (d *recordingDialer) recorded() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

func pinnedAddr(ip string, port int) string {
	return net.JoinHostPort(ip, fmt.Sprintf("%d", port))
}

func resultByIP(t *testing.T, resp ProbeResponse, ip string) IPProbeResult {
	t.Helper()
	for _, result := range resp.IPs {
		if result.IP == ip {
			return result
		}
	}
	t.Fatalf("response has no result for %q", ip)
	return IPProbeResult{}
}

func TestProbeRejectsBlockedAddresses(t *testing.T) {
	ca := newAuthority(t, "Synthetic Test CA", nil, 100, testNow.Add(-24*time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, ca, 200, []string{"app.example.com"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), nil)
	server := startTLSServer(t, tlsCertificate(leaf))

	public := netip.MustParseAddr("1.1.1.1")
	blocked := []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("10.1.2.3"),
		netip.MustParseAddr("100.64.0.1"),
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("fd00::1"),
		netip.MustParseAddr("::ffff:127.0.0.2"),
		netip.MustParseAddr("::ffff:192.168.1.1"),
		netip.MustParseAddr("64:ff9b::192.0.2.1"),
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("2001:db8::1"),
	}
	expectedBlocked := []string{
		"127.0.0.1",
		"10.1.2.3",
		"100.64.0.1",
		"169.254.169.254",
		"fd00::1",
		"127.0.0.2",
		"192.168.1.1",
		"64:ff9b::c000:201",
		"192.0.2.1",
		"2001:db8::1",
	}

	addrs := append(append([]netip.Addr{}, blocked...), public)
	resolver := &fakeResolver{addrs: addrs}
	dialer := newRecordingDialer(map[string]string{pinnedAddr("1.1.1.1", 443): server})
	prober := NewProber(Prober{Resolver: resolver, DialContext: dialer.dial, RootCAs: rootPool(ca.cert), Now: fixedNow})

	resp, err := prober.Probe(context.Background(), "App.Example.COM.", 0, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if resp.Hostname != "app.example.com" || resp.Port != 443 {
		t.Fatalf("unexpected response identity: hostname=%q port=%d", resp.Hostname, resp.Port)
	}

	for _, ip := range expectedBlocked {
		result := resultByIP(t, resp, ip)
		if result.Dialed {
			t.Errorf("blocked address %s was dialled", ip)
		}
		if result.Error != ErrBlockedNonPublicIP {
			t.Errorf("address %s error = %q, want %q", ip, result.Error, ErrBlockedNonPublicIP)
		}
		if result.ChainValid != nil || result.HostnameValid != nil || result.TLSVersion != "" {
			t.Errorf("blocked address %s leaked TLS fields", ip)
		}
		if result.Family != "ipv4" && result.Family != "ipv6" {
			t.Errorf("address %s family = %q", ip, result.Family)
		}
	}

	publicResult := resultByIP(t, resp, "1.1.1.1")
	if !publicResult.Dialed {
		t.Fatal("public address was not dialled")
	}
	if publicResult.Error != "" {
		t.Fatalf("public address error = %q", publicResult.Error)
	}
	if publicResult.ChainValid == nil || !*publicResult.ChainValid {
		t.Fatal("public address chain should be valid")
	}
	if publicResult.HostnameValid == nil || !*publicResult.HostnameValid {
		t.Fatal("public address hostname should be valid")
	}

	recorded := dialer.recorded()
	if len(recorded) != 1 || recorded[0] != pinnedAddr("1.1.1.1", 443) {
		t.Fatalf("dialed addresses = %v, want only pinned public address", recorded)
	}
}

func TestProbePinsIPv6Address(t *testing.T) {
	ca := newAuthority(t, "Synthetic Test CA", nil, 101, testNow.Add(-24*time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, ca, 201, []string{"app.example.com"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), nil)
	server := startTLSServer(t, tlsCertificate(leaf))

	const publicIP = "2606:4700:4700::1111"
	wantDial := pinnedAddr(publicIP, 8443)
	dialer := newRecordingDialer(map[string]string{wantDial: server})
	prober := NewProber(Prober{
		Resolver:    &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr(publicIP)}},
		DialContext: dialer.dial,
		RootCAs:     rootPool(ca.cert),
		Now:         fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 8443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if len(resp.IPs) != 1 {
		t.Fatalf("got %d IP results, want 1", len(resp.IPs))
	}
	if resp.IPs[0].Family != "ipv6" {
		t.Fatalf("family = %q, want ipv6", resp.IPs[0].Family)
	}
	recorded := dialer.recorded()
	if len(recorded) != 1 || recorded[0] != wantDial {
		t.Fatalf("dialed addresses = %v, want %q", recorded, wantDial)
	}
}

func TestProbeMultipleIPsDifferentCerts(t *testing.T) {
	ca := newAuthority(t, "Synthetic Test CA", nil, 102, testNow.Add(-24*time.Hour), testNow.Add(24*time.Hour))
	leafA := newLeaf(t, ca, 301, []string{"app.example.com"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), nil)
	leafB := newLeaf(t, ca, 302, []string{"app.example.com"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), nil)
	serverA := startTLSServer(t, tlsCertificate(leafA))
	serverB := startTLSServer(t, tlsCertificate(leafB))

	dialer := newRecordingDialer(map[string]string{
		pinnedAddr("1.1.1.1", 443): serverA,
		pinnedAddr("8.8.8.8", 443): serverB,
	})
	prober := NewProber(Prober{
		Resolver: &fakeResolver{addrs: []netip.Addr{
			netip.MustParseAddr("8.8.8.8"),
			netip.MustParseAddr("1.1.1.1"),
		}},
		DialContext: dialer.dial,
		RootCAs:     rootPool(ca.cert),
		Now:         fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if len(resp.IPs) != 2 {
		t.Fatalf("got %d IP results, want 2", len(resp.IPs))
	}
	if resp.IPs[0].IP != "1.1.1.1" || resp.IPs[1].IP != "8.8.8.8" {
		t.Fatalf("IP results not sorted IPv4 ascending: %v", []string{resp.IPs[0].IP, resp.IPs[1].IP})
	}
	if resp.IPs[0].CertID == resp.IPs[1].CertID {
		t.Fatal("different leaves should have different cert ids")
	}
	if len(resp.Certs) != 2 {
		t.Fatalf("got %d certs, want 2 distinct leaves", len(resp.Certs))
	}
}

func TestProbeFullIntermediateChain(t *testing.T) {
	root := newAuthority(t, "Synthetic Root CA", nil, 103, testNow.Add(-48*time.Hour), testNow.Add(48*time.Hour))
	intermediate := newAuthority(t, "Synthetic Intermediate CA", root, 104, testNow.Add(-36*time.Hour), testNow.Add(36*time.Hour))
	leaf := newLeaf(t, intermediate, 402, []string{"App.Example.com", "app.example.com"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), []net.IP{net.ParseIP("192.0.2.9")})
	cert := tlsCertificate(leaf, intermediate)
	serverA := startTLSServer(t, cert)
	serverB := startTLSServer(t, cert)

	dialer := newRecordingDialer(map[string]string{
		pinnedAddr("1.1.1.1", 443): serverA,
		pinnedAddr("8.8.8.8", 443): serverB,
	})
	prober := NewProber(Prober{
		Resolver: &fakeResolver{addrs: []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("8.8.8.8"),
		}},
		DialContext: dialer.dial,
		RootCAs:     rootPool(root.cert),
		Now:         fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if len(resp.Certs) != 2 {
		t.Fatalf("got %d deduplicated certs, want 2 (leaf + intermediate)", len(resp.Certs))
	}

	leafID := sha256Hex(leaf.der)
	intermediateID := sha256Hex(intermediate.der)
	for _, result := range resp.IPs {
		if !result.Dialed {
			t.Fatalf("IP %s not dialled", result.IP)
		}
		if result.ChainValid == nil || !*result.ChainValid {
			t.Fatalf("IP %s chain should be valid", result.IP)
		}
		if result.CertID != leafID {
			t.Fatalf("IP %s cert id = %q, want leaf id", result.IP, result.CertID)
		}
		if len(result.ChainCertIDs) != 2 || result.ChainCertIDs[0] != leafID || result.ChainCertIDs[1] != intermediateID {
			t.Fatalf("IP %s chain cert ids = %v, want [leaf intermediate]", result.IP, result.ChainCertIDs)
		}
	}

	var leafMeta, intermediateMeta *CertMetadata
	for i := range resp.Certs {
		switch resp.Certs[i].ID {
		case leafID:
			leafMeta = &resp.Certs[i]
		case intermediateID:
			intermediateMeta = &resp.Certs[i]
		}
	}
	if leafMeta == nil || intermediateMeta == nil {
		t.Fatalf("missing expected cert metadata: %+v", resp.Certs)
	}
	if len(leafMeta.Names) != 1 || leafMeta.Names[0] != "app.example.com" {
		t.Fatalf("leaf names = %v, want lowercased deduplicated DNS names", leafMeta.Names)
	}
	if len(leafMeta.IPSANs) != 1 || leafMeta.IPSANs[0] != "192.0.2.9" {
		t.Fatalf("leaf IP SANs = %v", leafMeta.IPSANs)
	}
	if leafMeta.KeyAlgorithm != "ECDSA" || leafMeta.KeyBits != 256 {
		t.Fatalf("leaf key = %s/%d, want ECDSA/256", leafMeta.KeyAlgorithm, leafMeta.KeyBits)
	}
	if leafMeta.SignatureAlgorithm != "ECDSA-SHA256" {
		t.Fatalf("leaf signature algorithm = %q, want ECDSA-SHA256", leafMeta.SignatureAlgorithm)
	}
	if leafMeta.IsCA {
		t.Fatal("leaf should not be a CA")
	}
	if !intermediateMeta.IsCA {
		t.Fatal("intermediate should be a CA")
	}
	if leafMeta.AKI == "" || leafMeta.SKI == "" {
		t.Fatalf("leaf AKI/SKI should be populated: %q/%q", leafMeta.AKI, leafMeta.SKI)
	}
	if !regexp.MustCompile(`^[0-9a-f]+$`).MatchString(leafMeta.Serial) || len(leafMeta.Serial)%2 != 0 {
		t.Fatalf("leaf serial = %q, want even-length lowercase hex", leafMeta.Serial)
	}
}

func TestProbeExpiredLeaf(t *testing.T) {
	ca := newAuthority(t, "Synthetic Test CA", nil, 105, testNow.Add(-96*time.Hour), testNow.Add(48*time.Hour))
	leaf := newLeaf(t, ca, 403, []string{"app.example.com"}, testNow.Add(-48*time.Hour), testNow.Add(-time.Hour), nil)
	server := startTLSServer(t, tlsCertificate(leaf))

	dialer := newRecordingDialer(map[string]string{pinnedAddr("1.1.1.1", 443): server})
	prober := NewProber(Prober{
		Resolver:    &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: dialer.dial,
		RootCAs:     rootPool(ca.cert),
		Now:         fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	result := resp.IPs[0]
	if !result.Dialed {
		t.Fatal("expired leaf should still be dialled")
	}
	if result.ChainValid == nil || *result.ChainValid {
		t.Fatal("expired leaf chain should be invalid")
	}
	if result.CertID == "" || len(resp.Certs) != 1 {
		t.Fatal("expired leaf metadata should still be returned")
	}
}

func TestProbeUntrustedLeaf(t *testing.T) {
	ca := newAuthority(t, "Synthetic Test CA", nil, 106, testNow.Add(-24*time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, ca, 404, []string{"app.example.com"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), nil)
	server := startTLSServer(t, tlsCertificate(leaf))

	dialer := newRecordingDialer(map[string]string{pinnedAddr("1.1.1.1", 443): server})
	prober := NewProber(Prober{
		Resolver:    &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: dialer.dial,
		RootCAs:     x509.NewCertPool(),
		Now:         fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	result := resp.IPs[0]
	if result.ChainValid == nil || *result.ChainValid {
		t.Fatal("untrusted leaf chain should be invalid")
	}
	if result.CertID == "" || len(resp.Certs) != 1 {
		t.Fatal("untrusted leaf metadata should still be returned")
	}
}

func TestProbeHostnameMismatch(t *testing.T) {
	ca := newAuthority(t, "Synthetic Test CA", nil, 107, testNow.Add(-24*time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, ca, 405, []string{"other.example.com"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), nil)
	server := startTLSServer(t, tlsCertificate(leaf))

	dialer := newRecordingDialer(map[string]string{pinnedAddr("1.1.1.1", 443): server})
	prober := NewProber(Prober{
		Resolver:    &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: dialer.dial,
		RootCAs:     rootPool(ca.cert),
		Now:         fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	result := resp.IPs[0]
	if result.ChainValid == nil || !*result.ChainValid {
		t.Fatal("hostname-independent chain should still be valid")
	}
	if result.HostnameValid == nil || *result.HostnameValid {
		t.Fatal("hostname should be invalid for other.example.com")
	}
}

func TestProbeOCSPStapled(t *testing.T) {
	ca := newAuthority(t, "Synthetic Test CA", nil, 108, testNow.Add(-24*time.Hour), testNow.Add(24*time.Hour))
	leafStapled := newLeaf(t, ca, 406, []string{"app.example.com"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), nil)
	leafPlain := newLeaf(t, ca, 407, []string{"app.example.com"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), nil)

	stapledCert := tlsCertificate(leafStapled)
	stapledCert.OCSPStaple = []byte("synthetic-ocsp-response")
	serverStapled := startTLSServer(t, stapledCert)
	serverPlain := startTLSServer(t, tlsCertificate(leafPlain))

	dialer := newRecordingDialer(map[string]string{
		pinnedAddr("1.1.1.1", 443): serverStapled,
		pinnedAddr("8.8.8.8", 443): serverPlain,
	})
	prober := NewProber(Prober{
		Resolver: &fakeResolver{addrs: []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("8.8.8.8"),
		}},
		DialContext: dialer.dial,
		RootCAs:     rootPool(ca.cert),
		Now:         fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	stapled := resultByIP(t, resp, "1.1.1.1")
	plain := resultByIP(t, resp, "8.8.8.8")
	if stapled.OCSPStapled == nil || !*stapled.OCSPStapled {
		t.Fatal("stapled server should report ocspStapled true")
	}
	if plain.OCSPStapled == nil || *plain.OCSPStapled {
		t.Fatal("plain server should report ocspStapled false")
	}
}

func TestProbeSCTCountPresent(t *testing.T) {
	ca := newAuthority(t, "Synthetic Test CA", nil, 109, testNow.Add(-24*time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, ca, 408, []string{"app.example.com"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), nil)
	server := startTLSServer(t, tlsCertificate(leaf))

	dialer := newRecordingDialer(map[string]string{pinnedAddr("1.1.1.1", 443): server})
	prober := NewProber(Prober{
		Resolver:    &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: dialer.dial,
		RootCAs:     rootPool(ca.cert),
		Now:         fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if resp.IPs[0].SCTCount == nil {
		t.Fatal("sctCount should be present on a dialled result")
	}
	if *resp.IPs[0].SCTCount != 0 {
		t.Fatalf("plain server sctCount = %d, want 0", *resp.IPs[0].SCTCount)
	}
}

func TestProbeDNSFailure(t *testing.T) {
	resolver := &fakeResolver{err: errors.New("synthetic resolver failure")}
	dialed := false
	prober := NewProber(Prober{
		Resolver: resolver,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("should not dial")
		},
		Now: fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe returned error for DNS failure: %v", err)
	}
	if resp.Error != ErrDNSFailed {
		t.Fatalf("response error = %q, want %q", resp.Error, ErrDNSFailed)
	}
	if len(resp.IPs) != 0 || len(resp.Certs) != 0 {
		t.Fatalf("DNS failure response should be empty: %+v", resp)
	}
	if dialed {
		t.Fatal("DNS failure must not dial")
	}
}

func TestProbeNoAddresses(t *testing.T) {
	dialed := false
	prober := NewProber(Prober{
		Resolver: &fakeResolver{},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("should not dial")
		},
		Now: fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe returned error for empty DNS: %v", err)
	}
	if resp.Error != ErrNoAddresses {
		t.Fatalf("response error = %q, want %q", resp.Error, ErrNoAddresses)
	}
	if dialed {
		t.Fatal("empty DNS must not dial")
	}
}

func TestProbeMaxIPsDedupAndSort(t *testing.T) {
	dialed := false
	prober := NewProber(Prober{
		Resolver: &fakeResolver{addrs: []netip.Addr{
			netip.MustParseAddr("203.0.113.9"),
			netip.MustParseAddr("203.0.113.1"),
			netip.MustParseAddr("203.0.113.1"),
			netip.MustParseAddr("::ffff:203.0.113.1"),
			netip.MustParseAddr("198.51.100.2"),
			netip.MustParseAddr("192.0.2.2"),
			netip.MustParseAddr("2001:db8::2"),
		}},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("should not dial")
		},
		MaxIPs: 3,
		Now:    fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if dialed {
		t.Fatal("documentation addresses must be blocked, not dialled")
	}
	got := make([]string, 0, len(resp.IPs))
	for _, result := range resp.IPs {
		got = append(got, result.IP)
	}
	want := []string{"192.0.2.2", "198.51.100.2", "203.0.113.1"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("sorted capped IPs = %v, want %v", got, want)
	}
}

func TestProbeBlockedOnlyNeverDials(t *testing.T) {
	prober := NewProber(Prober{
		Resolver: &fakeResolver{addrs: []netip.Addr{
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("192.0.2.10"),
			netip.MustParseAddr("2001:db8::10"),
		}},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			t.Fatalf("dial called for %q", addr)
			return nil, errors.New("unreachable")
		},
		Now: fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if len(resp.IPs) != 3 {
		t.Fatalf("got %d IPs, want 3", len(resp.IPs))
	}
	for _, result := range resp.IPs {
		if result.Dialed || result.Error != ErrBlockedNonPublicIP {
			t.Fatalf("blocked result = %+v", result)
		}
	}
}

func TestDefaultDialContextBlocksNonPublicIPs(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:443", "169.254.169.254:443"} {
		t.Run(addr, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			conn, err := defaultDialContext(ctx, "tcp", addr)
			if conn != nil {
				conn.Close()
			}
			if err == nil {
				t.Fatalf("defaultDialContext(%q) returned no error", addr)
			}
			if !strings.Contains(err.Error(), "blocked non-public ip") {
				t.Fatalf("defaultDialContext(%q) error = %v, want blocked non-public ip", addr, err)
			}
		})
	}
}

type syntheticTimeoutError struct{}

func (syntheticTimeoutError) Error() string   { return "synthetic timeout" }
func (syntheticTimeoutError) Timeout() bool   { return true }
func (syntheticTimeoutError) Temporary() bool { return true }

type fakeAddr struct{}

func (fakeAddr) Network() string { return "tcp" }
func (fakeAddr) String() string  { return "synthetic" }

type fakeConn struct{}

func (fakeConn) Read([]byte) (int, error)         { return 0, syntheticTimeoutError{} }
func (fakeConn) Write(p []byte) (int, error)      { return len(p), nil }
func (fakeConn) Close() error                     { return nil }
func (fakeConn) LocalAddr() net.Addr              { return fakeAddr{} }
func (fakeConn) RemoteAddr() net.Addr             { return fakeAddr{} }
func (fakeConn) SetDeadline(time.Time) error      { return nil }
func (fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (fakeConn) SetWriteDeadline(time.Time) error { return nil }

func TestProbeDialTimeoutCategory(t *testing.T) {
	prober := NewProber(Prober{
		Resolver: &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, syntheticTimeoutError{}
		},
		Now: fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if resp.IPs[0].Error != ErrDialTimeout {
		t.Fatalf("error = %q, want %q", resp.IPs[0].Error, ErrDialTimeout)
	}
}

func TestProbeDialFailedCategory(t *testing.T) {
	prober := NewProber(Prober{
		Resolver: &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("synthetic connection refused")
		},
		Now: fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if resp.IPs[0].Error != ErrDialFailed {
		t.Fatalf("error = %q, want %q", resp.IPs[0].Error, ErrDialFailed)
	}
	if strings.Contains(resp.IPs[0].Error, "refused") {
		t.Fatal("raw dial error leaked into response")
	}
}

func TestProbeHandshakeTimeoutCategory(t *testing.T) {
	prober := NewProber(Prober{
		Resolver: &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return fakeConn{}, nil
		},
		Now: fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if resp.IPs[0].Error != ErrHandshakeTimeout {
		t.Fatalf("error = %q, want %q", resp.IPs[0].Error, ErrHandshakeTimeout)
	}
}

type brokenConn struct{}

func (brokenConn) Read([]byte) (int, error)         { return 0, errors.New("synthetic broken handshake") }
func (brokenConn) Write(p []byte) (int, error)      { return len(p), nil }
func (brokenConn) Close() error                     { return nil }
func (brokenConn) LocalAddr() net.Addr              { return fakeAddr{} }
func (brokenConn) RemoteAddr() net.Addr             { return fakeAddr{} }
func (brokenConn) SetDeadline(time.Time) error      { return nil }
func (brokenConn) SetReadDeadline(time.Time) error  { return nil }
func (brokenConn) SetWriteDeadline(time.Time) error { return nil }

func TestProbeHandshakeFailedCategory(t *testing.T) {
	prober := NewProber(Prober{
		Resolver: &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return brokenConn{}, nil
		},
		Now: fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if resp.IPs[0].Error != ErrHandshakeFailed {
		t.Fatalf("error = %q, want %q", resp.IPs[0].Error, ErrHandshakeFailed)
	}
}

func TestProbeInvalidInput(t *testing.T) {
	resolver := &fakeResolver{}
	prober := NewProber(Prober{
		Resolver: resolver,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			t.Fatalf("dial called for %q", addr)
			return nil, nil
		},
		Now: fixedNow,
	})

	if _, err := prober.Probe(context.Background(), "127.0.0.1", 443, 0); err == nil {
		t.Fatal("invalid hostname should return an error")
	}
	if _, err := prober.Probe(context.Background(), "app.example.com", 70000, 0); err == nil {
		t.Fatal("invalid port should return an error")
	}
	if resolver.calls != 0 {
		t.Fatalf("resolver called %d times for invalid input, want 0", resolver.calls)
	}
}

func TestTimeoutClamp(t *testing.T) {
	tests := []struct {
		in   time.Duration
		want time.Duration
	}{
		{0, defaultTimeout},
		{-5 * time.Second, defaultTimeout},
		{500 * time.Millisecond, minTimeout},
		{time.Second, time.Second},
		{10 * time.Second, 10 * time.Second},
		{time.Hour, maxTimeout},
	}
	for _, tt := range tests {
		if got := clampTimeout(tt.in); got != tt.want {
			t.Errorf("clampTimeout(%v) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestProbeClampsRequestedTimeout(t *testing.T) {
	tests := []struct {
		in        time.Duration
		wantAbove time.Duration
		wantBelow time.Duration
	}{
		{time.Millisecond, 500 * time.Millisecond, 2 * time.Second},
		{time.Hour, 20 * time.Second, 31 * time.Second},
	}
	for _, tt := range tests {
		var remaining time.Duration
		prober := NewProber(Prober{
			Resolver: &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				deadline, ok := ctx.Deadline()
				if !ok {
					return nil, errors.New("missing deadline")
				}
				remaining = time.Until(deadline)
				return nil, errors.New("stop after observing deadline")
			},
			Now: fixedNow,
		})
		if _, err := prober.Probe(context.Background(), "app.example.com", 443, tt.in); err != nil {
			t.Fatalf("Probe error: %v", err)
		}
		if remaining <= tt.wantAbove || remaining > tt.wantBelow {
			t.Errorf("requested timeout %v produced remaining %v, want (%v, %v]", tt.in, remaining, tt.wantAbove, tt.wantBelow)
		}
	}
}

func TestNewProberBounds(t *testing.T) {
	tests := []struct {
		name        string
		in          Prober
		wantMaxIPs  int
		wantWorkers int
		wantTimeout time.Duration
	}{
		{"zero values", Prober{}, defaultMaxIPs, defaultConcurrency, defaultTimeout},
		{"negative max ips", Prober{MaxIPs: -1}, defaultMaxIPs, defaultConcurrency, defaultTimeout},
		{"large max ips", Prober{MaxIPs: 1000}, maxMaxIPs, defaultConcurrency, defaultTimeout},
		{"small concurrency", Prober{Concurrency: 0}, defaultMaxIPs, defaultConcurrency, defaultTimeout},
		{"large concurrency", Prober{Concurrency: 1000}, defaultMaxIPs, maxConcurrency, defaultTimeout},
		{"small timeout", Prober{DefaultTimeout: 10 * time.Millisecond}, defaultMaxIPs, defaultConcurrency, minTimeout},
		{"large timeout", Prober{DefaultTimeout: time.Hour}, defaultMaxIPs, defaultConcurrency, maxTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NewProber(tt.in)
			if got.MaxIPs != tt.wantMaxIPs {
				t.Errorf("MaxIPs = %d, want %d", got.MaxIPs, tt.wantMaxIPs)
			}
			if got.Concurrency != tt.wantWorkers {
				t.Errorf("Concurrency = %d, want %d", got.Concurrency, tt.wantWorkers)
			}
			if got.DefaultTimeout != tt.wantTimeout {
				t.Errorf("DefaultTimeout = %v, want %v", got.DefaultTimeout, tt.wantTimeout)
			}
		})
	}
}

func TestProbeResponseJSONShape(t *testing.T) {
	root := newAuthority(t, "Synthetic Root CA", nil, 120, testNow.Add(-48*time.Hour), testNow.Add(48*time.Hour))
	intermediate := newAuthority(t, "Synthetic Intermediate CA", root, 121, testNow.Add(-36*time.Hour), testNow.Add(36*time.Hour))
	leaf := newLeaf(t, intermediate, 500, []string{"app.example.com"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), nil)
	server := startTLSServer(t, tlsCertificate(leaf, intermediate))

	dialer := newRecordingDialer(map[string]string{pinnedAddr("1.1.1.1", 443): server})
	prober := NewProber(Prober{
		Resolver:    &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: dialer.dial,
		RootCAs:     rootPool(root.cert),
		Now:         fixedNow,
	})

	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}

	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	text := string(data)
	for _, forbidden := range []string{"BEGIN ", "PRIVATE KEY", "END CERTIFICATE", "pem"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("response JSON contains forbidden marker %q", forbidden)
		}
	}

	var roundTrip ProbeResponse
	if err := json.Unmarshal(data, &roundTrip); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if roundTrip.Hostname != "app.example.com" || roundTrip.Port != 443 {
		t.Fatalf("round-trip identity = %q/%d", roundTrip.Hostname, roundTrip.Port)
	}
	if len(roundTrip.Certs) == 0 || len(roundTrip.IPs) == 0 {
		t.Fatal("round-trip should include certs and ips")
	}

	idPattern := regexp.MustCompile(`^[0-9a-f]{64}$`)
	serialPattern := regexp.MustCompile(`^[0-9a-f]+$`)
	timePattern := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
	for _, cert := range roundTrip.Certs {
		if !idPattern.MatchString(cert.ID) {
			t.Errorf("cert id %q is not 64 lowercase hex chars", cert.ID)
		}
		if !serialPattern.MatchString(cert.Serial) || len(cert.Serial)%2 != 0 {
			t.Errorf("cert serial %q is not even-length lowercase hex", cert.Serial)
		}
		if !timePattern.MatchString(cert.NotBefore) || !timePattern.MatchString(cert.NotAfter) {
			t.Errorf("cert times are not Z form: %q / %q", cert.NotBefore, cert.NotAfter)
		}
		for _, name := range cert.Names {
			if name != strings.ToLower(name) {
				t.Errorf("cert name is not lowercased: %q", name)
			}
		}
	}
	if !timePattern.MatchString(roundTrip.ObservedAt) {
		t.Errorf("observedAt %q is not Z form", roundTrip.ObservedAt)
	}
	for _, ip := range roundTrip.IPs {
		if !idPattern.MatchString(ip.CertID) {
			t.Errorf("IP cert id %q is not 64 lowercase hex chars", ip.CertID)
		}
		if !timePattern.MatchString(ip.ObservedAt) {
			t.Errorf("IP observedAt %q is not Z form", ip.ObservedAt)
		}
	}
}

func TestErrorCategoriesAllowlisted(t *testing.T) {
	allowed := map[string]bool{
		"":                    true,
		ErrBlockedNonPublicIP: true,
		ErrDNSFailed:          true,
		ErrNoAddresses:        true,
		ErrDialTimeout:        true,
		ErrDialFailed:         true,
		ErrHandshakeTimeout:   true,
		ErrHandshakeFailed:    true,
		ErrNoPeerCertificates: true,
		ErrInternal:           true,
	}

	prober := NewProber(Prober{
		Resolver: &fakeResolver{addrs: []netip.Addr{
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("1.1.1.1"),
		}},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, syntheticTimeoutError{}
		},
		Now: fixedNow,
	})
	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 0)
	if err != nil {
		t.Fatalf("Probe error: %v", err)
	}
	if !allowed[resp.Error] {
		t.Fatalf("response error %q not allowlisted", resp.Error)
	}
	for _, result := range resp.IPs {
		if !allowed[result.Error] {
			t.Fatalf("IP error %q not allowlisted", result.Error)
		}
	}
}

func TestSerialHex(t *testing.T) {
	tests := []struct {
		in   *big.Int
		want string
	}{
		{nil, "00"},
		{big.NewInt(0), "00"},
		{big.NewInt(1), "01"},
		{big.NewInt(0x12), "12"},
		{big.NewInt(0x123), "0123"},
		{big.NewInt(0x1234), "1234"},
		{new(big.Int).Neg(big.NewInt(0x1234)), "1234"},
	}
	for _, tt := range tests {
		if got := serialHex(tt.in); got != tt.want {
			t.Errorf("serialHex(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSHA256Hex(t *testing.T) {
	got := sha256Hex([]byte("synthetic"))
	if len(got) != 64 {
		t.Fatalf("length = %d, want 64", len(got))
	}
	if _, err := hex.DecodeString(got); err != nil {
		t.Fatalf("not hex: %v", err)
	}
}

func TestProbeDefaultModeStillRejectsInternalNamesAndPrivateAddresses(t *testing.T) {
	ca := newAuthority(t, "Synthetic Test CA", nil, 300, testNow.Add(-24*time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, ca, 301, []string{"app.example.com"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), nil)
	server := startTLSServer(t, tlsCertificate(leaf))
	dialer := newRecordingDialer(map[string]string{pinnedAddr("10.1.2.3", 443): server})

	prober := NewProber(Prober{Resolver: &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("10.1.2.3")}},
		DialContext: dialer.dial, Now: fixedNow})
	if _, err := prober.Probe(context.Background(), "app.internal", 443, 2*time.Second); err == nil {
		t.Fatal("Probe(app.internal) without opt-in = nil error, want a hostname rejection")
	}
	resp, err := prober.Probe(context.Background(), "app.example.com", 443, 2*time.Second)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	result := resultByIP(t, resp, "10.1.2.3")
	if result.Error != ErrBlockedNonPublicIP || result.Dialed {
		t.Fatalf("default mode result = %+v, want blocked and not dialled", result)
	}
	if got := dialer.recorded(); len(got) != 0 {
		t.Fatalf("default mode dialed %v, want nothing", got)
	}
}

func TestProbeAllowsRFC1918AndULAAfterOptIn(t *testing.T) {
	ca := newAuthority(t, "Synthetic Test CA", nil, 310, testNow.Add(-24*time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, ca, 311, []string{"app.internal"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), nil)
	server := startTLSServer(t, tlsCertificate(leaf))
	dialer := newRecordingDialer(map[string]string{
		pinnedAddr("10.1.2.3", 443): server,
		pinnedAddr("fd00::5", 443):  server,
	})

	prober := NewProber(Prober{
		Resolver:        &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("fd00::5")}},
		DialContext:     dialer.dial,
		Now:             fixedNow,
		AllowPrivateIPs: true,
	})
	resp, err := prober.Probe(context.Background(), "app.internal", 443, 2*time.Second)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if resp.Hostname != "app.internal" || resp.Error != "" {
		t.Fatalf("response identity = %q error = %q", resp.Hostname, resp.Error)
	}
	for _, ip := range []string{"10.1.2.3", "fd00::5"} {
		result := resultByIP(t, resp, ip)
		if !result.Dialed || result.Error != "" || result.CertID == "" {
			t.Fatalf("result for %s = %+v, want a dialled certificate", ip, result)
		}
	}
	if got := len(dialer.recorded()); got != 2 {
		t.Fatalf("dial count = %d, want 2", got)
	}
}

func TestProbeInternalModeStillBlocksMetadataLoopbackAndCGNAT(t *testing.T) {
	dialer := newRecordingDialer(map[string]string{})
	prober := NewProber(Prober{
		Resolver: &fakeResolver{addrs: []netip.Addr{
			netip.MustParseAddr("169.254.169.254"),
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("::1"),
			netip.MustParseAddr("100.64.0.9"),
			netip.MustParseAddr("fe80::1"),
			netip.MustParseAddr("0.0.0.0"),
		}},
		DialContext:     dialer.dial,
		Now:             fixedNow,
		AllowPrivateIPs: true,
	})
	resp, err := prober.Probe(context.Background(), "app.internal", 443, 2*time.Second)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	for _, result := range resp.IPs {
		if result.Dialed || result.Error != ErrBlockedNonPublicIP {
			t.Fatalf("result %+v, want blocked and not dialled", result)
		}
	}
	if got := dialer.recorded(); len(got) != 0 {
		t.Fatalf("internal mode dialed %v, want nothing", got)
	}
}

func TestProbeResolvedNonPublicIPBeforeTruncation(t *testing.T) {
	ca := newAuthority(t, "Synthetic Split Horizon CA", nil, 410, testNow.Add(-24*time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, ca, 411, []string{"app.example.com"}, testNow.Add(-time.Hour), testNow.Add(time.Hour), nil)
	server := startTLSServer(t, tlsCertificate(leaf))

	dialTargets := make(map[string]string, 17)
	pub17 := make([]netip.Addr, 0, 17)
	for i := 1; i <= 17; i++ {
		ip := fmt.Sprintf("1.1.1.%d", i)
		pub17 = append(pub17, netip.MustParseAddr(ip))
		dialTargets[pinnedAddr(ip, 443)] = server
	}
	dialer := newRecordingDialer(dialTargets)

	t.Run("private and ULA answers beyond MaxIPs set resolvedNonPublicIp=true", func(t *testing.T) {
		addrs := append([]netip.Addr(nil), pub17[:16]...)
		addrs = append(addrs, netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fc00::1"))
		prober := NewProber(Prober{
			Resolver:    &fakeResolver{addrs: addrs},
			DialContext: dialer.dial,
			RootCAs:     rootPool(ca.cert),
			Now:         fixedNow,
			MaxIPs:      16,
		})
		resp, err := prober.Probe(context.Background(), "app.example.com", 443, 2*time.Second)
		if err != nil {
			t.Fatalf("Probe: %v", err)
		}
		if len(resp.IPs) != 16 {
			t.Fatalf("len(IPs) = %d, want 16", len(resp.IPs))
		}
		if !resp.IPsTruncated {
			t.Fatal("IPsTruncated = false, want true")
		}
		if resp.ResolvedNonPublicIP == nil || !*resp.ResolvedNonPublicIP {
			t.Fatalf("ResolvedNonPublicIP = %v, want true", resp.ResolvedNonPublicIP)
		}
		raw, err := json.Marshal(resp)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		text := string(raw)
		if !strings.Contains(text, `"resolvedNonPublicIp":true`) || !strings.Contains(text, `"ipsTruncated":true`) {
			t.Fatalf("encoded JSON missing expected truncation flags: %s", text)
		}
	})

	t.Run("all-public addresses beyond MaxIPs set resolvedNonPublicIp=false and ipsTruncated=true", func(t *testing.T) {
		prober := NewProber(Prober{
			Resolver:    &fakeResolver{addrs: pub17},
			DialContext: dialer.dial,
			RootCAs:     rootPool(ca.cert),
			Now:         fixedNow,
			MaxIPs:      16,
		})
		resp, err := prober.Probe(context.Background(), "app.example.com", 443, 2*time.Second)
		if err != nil {
			t.Fatalf("Probe: %v", err)
		}
		if len(resp.IPs) != 16 || !resp.IPsTruncated {
			t.Fatalf("len(IPs)=%d IPsTruncated=%v, want 16/true", len(resp.IPs), resp.IPsTruncated)
		}
		if resp.ResolvedNonPublicIP == nil || *resp.ResolvedNonPublicIP {
			t.Fatalf("ResolvedNonPublicIP = %v, want false", resp.ResolvedNonPublicIP)
		}
		raw, err := json.Marshal(resp)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		text := string(raw)
		if !strings.Contains(text, `"resolvedNonPublicIp":false`) || !strings.Contains(text, `"ipsTruncated":true`) {
			t.Fatalf("encoded JSON missing expected all-public truncation flags: %s", text)
		}
	})

	t.Run("untruncated public addresses set ipsTruncated=false and resolvedNonPublicIp=false", func(t *testing.T) {
		prober := NewProber(Prober{
			Resolver:    &fakeResolver{addrs: pub17[:2]},
			DialContext: dialer.dial,
			RootCAs:     rootPool(ca.cert),
			Now:         fixedNow,
			MaxIPs:      16,
		})
		resp, err := prober.Probe(context.Background(), "app.example.com", 443, 2*time.Second)
		if err != nil {
			t.Fatalf("Probe: %v", err)
		}
		if resp.IPsTruncated {
			t.Fatal("IPsTruncated = true, want false")
		}
		if resp.ResolvedNonPublicIP == nil || *resp.ResolvedNonPublicIP {
			t.Fatalf("ResolvedNonPublicIP = %v, want false", resp.ResolvedNonPublicIP)
		}
	})
}
