package saml

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// testCert returns a self-signed certificate plus its DER and the key, valid for
// the given DNS names. Only documentation-range names (.test, example.com) are
// used in fixtures; nothing contacts a public address.
func testCert(t *testing.T, cn string, sans ...string) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              sans,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, der
}

func metadataXML(entityID, use string, der []byte) []byte {
	b64 := base64.StdEncoding.EncodeToString(der)
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + entityID + `" validUntil="2027-01-01T00:00:00Z">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="` + use + `">
      <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
        <X509Data><X509Certificate>` + b64 + `</X509Certificate></X509Data>
      </KeyInfo>
    </KeyDescriptor>
  </IDPSSODescriptor>
</EntityDescriptor>`)
}

func TestParse(t *testing.T) {
	_, der := testCert(t, "idp.example.test", "idp.example.test")
	meta, err := Parse(metadataXML("https://idp.example.test", "signing", der))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if meta.EntityID != "https://idp.example.test" {
		t.Errorf("EntityID = %q", meta.EntityID)
	}
	if meta.ValidUntil != "2027-01-01T00:00:00Z" {
		t.Errorf("ValidUntil = %q", meta.ValidUntil)
	}
	if len(meta.KeyDescriptors) != 1 {
		t.Fatalf("KeyDescriptors = %d, want 1", len(meta.KeyDescriptors))
	}
	if meta.KeyDescriptors[0].Use != "signing" {
		t.Errorf("Use = %q, want signing", meta.KeyDescriptors[0].Use)
	}
	if meta.KeyDescriptors[0].Cert.Subject == "" {
		t.Error("cert subject is empty")
	}
}

func TestParseOmittedUseAndMultipleCerts(t *testing.T) {
	_, der := testCert(t, "idp.example.test", "idp.example.test")
	b64 := base64.StdEncoding.EncodeToString(der)
	doc := []byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.test">
  <IDPSSODescriptor>
    <KeyDescriptor><KeyInfo><X509Data><X509Certificate>` + b64 + `</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
    <KeyDescriptor use="encryption"><KeyInfo><X509Data><X509Certificate>` + b64 + `</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
  </IDPSSODescriptor>
</EntityDescriptor>`)
	meta, err := Parse(doc)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(meta.KeyDescriptors) != 2 {
		t.Fatalf("KeyDescriptors = %d, want 2", len(meta.KeyDescriptors))
	}
	if meta.KeyDescriptors[0].Use != "" {
		t.Errorf("first Use = %q, want empty (omitted)", meta.KeyDescriptors[0].Use)
	}
	if meta.KeyDescriptors[1].Use != "encryption" {
		t.Errorf("second Use = %q, want encryption", meta.KeyDescriptors[1].Use)
	}
}

func TestParseInvalid(t *testing.T) {
	if _, err := Parse([]byte("not xml")); !errors.Is(err, ErrInvalidXML) {
		t.Errorf("Parse(non-XML) = %v, want ErrInvalidXML", err)
	}
	if _, err := Parse([]byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"></EntityDescriptor>`)); !errors.Is(err, ErrInvalidXML) {
		t.Errorf("Parse(no entityID) = %v, want ErrInvalidXML", err)
	}
}

func TestParseSkipsUnparsableCert(t *testing.T) {
	doc := []byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.test">
  <IDPSSODescriptor><KeyDescriptor use="signing"><KeyInfo><X509Data><X509Certificate>!!!not-base64!!!</X509Certificate></X509Data></KeyInfo></KeyDescriptor></IDPSSODescriptor>
</EntityDescriptor>`)
	meta, err := Parse(doc)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(meta.KeyDescriptors) != 0 {
		t.Errorf("KeyDescriptors = %d, want 0 (skipped unparsable cert)", len(meta.KeyDescriptors))
	}
}

type testResolver struct {
	addrs []netip.Addr
	err   error
}

func (r testResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return r.addrs, r.err
}

// newTestServer starts a loopback TLS server serving handler, and returns it plus
// a Client whose resolver reports the given public IP and whose dialer maps that
// IP to the loopback server. The URL hostname is a documentation-only domain.
func newTestClient(t *testing.T, handler http.Handler, publicIP netip.Addr) (*httptest.Server, Client) {
	t.Helper()
	cert, _ := testCert(t, "metadata.example.com", "metadata.example.com")
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	pool.AddCert(leaf)

	client := Client{
		Resolver: testResolver{addrs: []netip.Addr{publicIP}},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
		RootCAs: pool,
	}
	return srv, client
}

func TestFetchHappyPath(t *testing.T) {
	_, der := testCert(t, "idp.example.test", "idp.example.test")
	srv, client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		_, _ = w.Write(metadataXML("https://idp.example.test", "signing", der))
	}), netip.MustParseAddr("1.1.1.1"))

	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	url := fmt.Sprintf("https://metadata.example.com:%s/metadata", port)

	meta, err := client.Fetch(context.Background(), url, 5*time.Second)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if meta.EntityID != "https://idp.example.test" || len(meta.KeyDescriptors) != 1 {
		t.Errorf("meta = %+v", meta)
	}
}

func TestFetchRejectsNonHTTPS(t *testing.T) {
	client := Client{Resolver: testResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}}}
	if _, err := client.Fetch(context.Background(), "http://metadata.example.com/", time.Second); !errors.Is(err, ErrInvalidURL) {
		t.Errorf("Fetch(http) = %v, want ErrInvalidURL", err)
	}
}

func TestFetchRejectsIPLiteral(t *testing.T) {
	client := Client{Resolver: testResolver{}}
	if _, err := client.Fetch(context.Background(), "https://127.0.0.1/", time.Second); !errors.Is(err, ErrInvalidURL) {
		t.Errorf("Fetch(ip literal) = %v, want ErrInvalidURL", err)
	}
}

func TestFetchDNSFailed(t *testing.T) {
	client := Client{Resolver: testResolver{err: errors.New("no such host")}}
	if _, err := client.Fetch(context.Background(), "https://metadata.example.com/", time.Second); !errors.Is(err, ErrDNSFailed) {
		t.Errorf("Fetch(dns fail) = %v, want ErrDNSFailed", err)
	}
}

func TestFetchNoPublicAddress(t *testing.T) {
	client := Client{Resolver: testResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}}
	if _, err := client.Fetch(context.Background(), "https://metadata.example.com/", time.Second); !errors.Is(err, ErrNoPublicAddress) {
		t.Errorf("Fetch(private ip) = %v, want ErrNoPublicAddress", err)
	}
}

func TestFetchRefusesRedirect(t *testing.T) {
	_, client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://metadata.example.com/other", http.StatusFound)
	}), netip.MustParseAddr("1.1.1.1"))
	if _, err := client.Fetch(context.Background(), "https://metadata.example.com/", 5*time.Second); !errors.Is(err, ErrRedirect) {
		t.Errorf("Fetch(redirect) = %v, want ErrRedirect", err)
	}
}

func TestFetchTooLarge(t *testing.T) {
	_, client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 1024*1024+1))
	}), netip.MustParseAddr("1.1.1.1"))
	client.MaxBodyBytes = 1024 * 1024
	if _, err := client.Fetch(context.Background(), "https://metadata.example.com/", 5*time.Second); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Fetch(too large) = %v, want ErrTooLarge", err)
	}
}
