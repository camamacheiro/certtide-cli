package audit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

type stubResolver struct {
	addrs []netip.Addr
	err   error
}

func (r stubResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return r.addrs, r.err
}

func loopbackHTTPSServer(t *testing.T, handler http.Handler) (*httptest.Server, *x509.CertPool, tlsprobe.DialContextFunc) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ct-primary.contoso.com"},
		DNSNames:              []string{"ct-primary.contoso.com", "ct-fallback.contoso.com"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
			Leaf:        leaf,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	return srv, pool, dial
}

func TestParseCertSpotterJSONDedupeWildcardsAndSlashDN(t *testing.T) {
	raw := []byte(`[
	  {
	    "dns_names": ["*.contoso.com"],
	    "not_before": "2026-09-01T12:00:00.500Z",
	    "not_after": "2026-11-30T12:00:00Z",
	    "seen_at": "2026-09-01T12:05:00Z",
	    "serial_number": "0x00ab:cd",
	    "issuer": {"name": "/C=US/O=Let's Encrypt/CN=E6"}
	  },
	  {
	    "dns_names": ["*.contoso.com"],
	    "not_before": "2026-09-01T12:00:00Z",
	    "not_after": "2026-11-30T12:00:00Z",
	    "seen_at": "2026-09-01T12:01:00Z",
	    "serial_number": "abcd",
	    "issuer": {"name": "C=US, O=Let's Encrypt, CN=E6"}
	  },
	  {
	    "dns_names": ["*.contoso.com"],
	    "not_before": "2026-01-01T00:00:00Z",
	    "not_after": "2026-04-01T00:00:00Z",
	    "serial_number": "1122",
	    "issuer": {"name": "CN=Other"}
	  }
	]`)

	// Wildcard *.contoso.com matches sub.contoso.com, NOT contoso.com or deep.sub.contoso.com.
	certs, err := ParseCertSpotterJSON(raw, "app.contoso.com")
	if err != nil {
		t.Fatalf("ParseCertSpotterJSON error: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("len=%d, want 2 after precert dedupe (%+v)", len(certs), certs)
	}
	if certs[0].SeenAt != "2026-09-01T12:01:00Z" || CanonicalSerial(certs[0].Serial) != "abcd" {
		t.Fatalf("certs[0]=%+v, want earliest seenAt and canonical serial abcd", certs[0])
	}
	if certs[0].Issuer != "C=US, O=Let's Encrypt, CN=E6" {
		t.Fatalf("issuer=%q, want slash DN normalized", certs[0].Issuer)
	}

	apex, err := ParseCertSpotterJSON(raw, "contoso.com")
	if err != nil || len(apex) != 0 {
		t.Fatalf("apex match=%+v err=%v, want 0", apex, err)
	}
	deep, err := ParseCertSpotterJSON(raw, "deep.app.contoso.com")
	if err != nil || len(deep) != 0 {
		t.Fatalf("multi-label match=%+v err=%v, want 0", deep, err)
	}
}

func TestParseCrtShJSON(t *testing.T) {
	raw := []byte(`[
	  {
	    "name_value": "api.fabrikam.org\nwww.fabrikam.org",
	    "common_name": "api.fabrikam.org",
	    "issuer_name": "C=US, O=Let's Encrypt, CN=R10",
	    "serial_number": "04ff",
	    "not_before": "2026-08-01T00:00:00",
	    "not_after": "2026-10-30T00:00:00",
	    "entry_timestamp": "2026-08-01T00:02:00Z"
	  }
	]`)
	certs, err := ParseCrtShJSON(raw, "api.fabrikam.org")
	if err != nil {
		t.Fatalf("ParseCrtShJSON error: %v", err)
	}
	if len(certs) != 1 || certs[0].Provider != "crt.sh" || certs[0].NotBefore != "2026-08-01T00:00:00Z" {
		t.Fatalf("certs=%+v", certs)
	}
}

func TestHTTPCTClientPrimaryFallbackAndGuards(t *testing.T) {
	// Primary returns 429 -> falls back to crt.sh seamlessly over loopback HTTPS.
	hitCount := 0
	_, poolShared, dialShared := loopbackHTTPSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount++
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`[{
		  "name_value": "app.contoso.com",
		  "issuer_name": "CN=E6, O=Let's Encrypt, C=US",
		  "serial_number": "bb22",
		  "not_before": "2026-09-01T00:00:00Z",
		  "not_after": "2026-11-30T00:00:00Z",
		  "entry_timestamp": "2026-09-01T00:01:00Z"
		}]`))
	}))
	client := &HTTPCTClient{
		CertspotterBaseURL: "https://ct-primary.contoso.com/v1/issuances",
		CrtShBaseURL:       "https://ct-fallback.contoso.com/",
		Resolver:           stubResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext:        dialShared,
		RootCAs:            poolShared,
	}

	certs, provider, err := client.Fetch(context.Background(), "app.contoso.com")
	if err != nil {
		t.Fatalf("Fetch fallback error: %v", err)
	}
	if hitCount != 2 || provider != "crt.sh" || len(certs) != 1 || certs[0].Serial != "bb22" {
		t.Fatalf("hits=%d provider=%q certs=%+v", hitCount, provider, certs)
	}

	// Redirect refusal check.
	_, redirPool, redirDial := loopbackHTTPSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://127.0.0.1/evil", http.StatusFound)
	}))
	redirClient := &HTTPCTClient{
		CertspotterBaseURL: "https://ct-primary.contoso.com/v1/issuances",
		CrtShBaseURL:       "https://ct-fallback.contoso.com/",
		Resolver:           stubResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext:        redirDial,
		RootCAs:            redirPool,
	}
	if _, _, err := redirClient.Fetch(context.Background(), "app.contoso.com"); err == nil {
		t.Fatal("expected error when CT server redirects")
	}

	// Oversize response check (> MaxBodyBytes).
	_, bigPool, bigDial := loopbackHTTPSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 2048)))
	}))
	bigClient := &HTTPCTClient{
		CertspotterBaseURL: "https://ct-primary.contoso.com/v1/issuances",
		CrtShBaseURL:       "https://ct-fallback.contoso.com/",
		Resolver:           stubResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext:        bigDial,
		RootCAs:            bigPool,
		MaxBodyBytes:       512,
	}
	if _, _, err := bigClient.Fetch(context.Background(), "app.contoso.com"); err == nil {
		t.Fatal("expected error when CT response exceeds MaxBodyBytes")
	}

	// Non-public CT server IP must be blocked before dialling.
	dialCalled := false
	ssrfClient := &HTTPCTClient{
		CertspotterBaseURL: "https://ct-primary.contoso.com/v1/issuances",
		CrtShBaseURL:       "https://ct-fallback.contoso.com/",
		Resolver:           stubResolver{addrs: []netip.Addr{netip.MustParseAddr("169.254.169.254")}},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCalled = true
			return nil, nil
		},
		Timeout: time.Second,
	}
	if _, _, err := ssrfClient.Fetch(context.Background(), "app.contoso.com"); err == nil || dialCalled {
		t.Fatalf("expected SSRF block without dial (dialCalled=%v err=%v)", dialCalled, err)
	}
}

func TestParseCertSpotterJSONNoSerialKeepsFingerprintsDistinct(t *testing.T) {
	certHash := strings.Repeat("a1", 32)
	tbsHash := strings.Repeat("b2", 32)
	raw := []byte(`[
	  {
	    "dns_names": ["app.contoso.com"],
	    "not_before": "2026-09-01T00:00:00Z",
	    "not_after": "2026-11-30T00:00:00Z",
	    "seen_at": "2026-09-01T00:05:00Z",
	    "cert_sha256": "0x` + strings.ToUpper(certHash) + `",
	    "issuer": {"name": "C=US, O=Let's Encrypt, CN=E6"}
	  },
	  {
	    "dns_names": ["app.contoso.com"],
	    "not_before": "2026-09-01T00:00:00Z",
	    "not_after": "2026-11-30T00:00:00Z",
	    "seen_at": "2026-09-01T00:01:00Z",
	    "cert_sha256": "` + certHash + `",
	    "issuer": {"name": "C=US, O=Let's Encrypt, CN=E6"}
	  },
	  {
	    "dns_names": ["app.contoso.com"],
	    "not_before": "2026-06-01T00:00:00Z",
	    "not_after": "2026-08-30T00:00:00Z",
	    "seen_at": "2026-06-01T00:02:00Z",
	    "tbs_sha256": "` + tbsHash + `",
	    "issuer": {"name": "C=US, O=Let's Encrypt, CN=E6"}
	  },
	  {
	    "dns_names": ["app.contoso.com"],
	    "not_before": "2026-03-01T00:00:00Z",
	    "not_after": "2026-05-30T00:00:00Z",
	    "cert_sha256": "deadbeef",
	    "issuer": {"name": "C=US, O=Let's Encrypt, CN=E6"}
	  }
	]`)

	certs, err := ParseCertSpotterJSON(raw, "app.contoso.com")
	if err != nil {
		t.Fatalf("ParseCertSpotterJSON error: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("len(certs)=%d, want 2 (%+v)", len(certs), certs)
	}
	if certs[0].Serial != "" || certs[0].CertSHA256 != certHash || certs[0].TBSSHA256 != "" || certs[0].SeenAt != "2026-09-01T00:01:00Z" {
		t.Fatalf("certs[0]=%+v, want empty Serial, normalized CertSHA256, earliest SeenAt", certs[0])
	}
	if certs[1].Serial != "" || certs[1].CertSHA256 != "" || certs[1].TBSSHA256 != tbsHash {
		t.Fatalf("certs[1]=%+v, want empty Serial and normalized TBSSHA256", certs[1])
	}
}

func TestParseCertSpotterJSONMergesPrecertAndLeafByTBSSHA256(t *testing.T) {
	tbsHash := strings.Repeat("c3", 32)
	certHash := strings.Repeat("d4", 32)
	raw := []byte(`[
	  {
	    "dns_names": ["app.contoso.com"],
	    "not_before": "2026-09-01T00:00:00Z",
	    "not_after": "2026-11-30T00:00:00Z",
	    "seen_at": "2026-09-01T00:01:00Z",
	    "tbs_sha256": "` + tbsHash + `",
	    "issuer": {"name": "C=US, O=Let's Encrypt, CN=E6"}
	  },
	  {
	    "dns_names": ["app.contoso.com"],
	    "not_before": "2026-09-01T00:00:00Z",
	    "not_after": "2026-11-30T00:00:00Z",
	    "seen_at": "2026-09-01T00:05:00Z",
	    "tbs_sha256": "` + tbsHash + `",
	    "cert_sha256": "` + certHash + `",
	    "issuer": {"name": "C=US, O=Let's Encrypt, CN=E6"}
	  }
	]`)

	certs, err := ParseCertSpotterJSON(raw, "app.contoso.com")
	if err != nil {
		t.Fatalf("ParseCertSpotterJSON error: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("len(certs)=%d, want 1 merged entry (%+v)", len(certs), certs)
	}
	got := certs[0]
	if got.Serial != "" || got.SeenAt != "2026-09-01T00:01:00Z" || got.TBSSHA256 != tbsHash || got.CertSHA256 != certHash {
		t.Fatalf("merged=%+v, want empty Serial, earliest SeenAt, and both TBS/Cert SHA256 preserved", got)
	}
}

func TestParseCertSpotterJSONMergesMixedSerialAndSerialLessByTBSSHA256(t *testing.T) {
	tbsHash := strings.Repeat("e5", 32)
	certHash := strings.Repeat("f6", 32)

	if id := ctIdentity(CTCert{Serial: "4001", TBSSHA256: strings.ToUpper(tbsHash)}); id != "tbs:"+tbsHash {
		t.Fatalf("ctIdentity=%q, want tbs:%s even when Serial is populated", id, tbsHash)
	}

	precertJSON := `{
	  "dns_names": ["app.contoso.com"],
	  "not_before": "2026-06-01T00:00:00Z",
	  "not_after": "2026-08-30T00:00:00Z",
	  "seen_at": "2026-06-01T00:01:00Z",
	  "serial_number": "0x0040:01",
	  "tbs_sha256": "0x` + strings.ToUpper(tbsHash) + `",
	  "issuer": {"name": "C=US, O=Let's Encrypt, CN=E6"}
	}`
	leafJSON := `{
	  "dns_names": ["app.contoso.com"],
	  "not_before": "2026-06-01T00:00:00Z",
	  "not_after": "2026-08-30T00:00:00Z",
	  "seen_at": "2026-06-01T00:05:00Z",
	  "tbs_sha256": "` + tbsHash + `",
	  "cert_sha256": "` + certHash + `",
	  "issuer": {"name": "C=US, O=Let's Encrypt, CN=E6"}
	}`

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"precert first", "[" + precertJSON + "," + leafJSON + "]"},
		{"leaf first", "[" + leafJSON + "," + precertJSON + "]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certs, err := ParseCertSpotterJSON([]byte(tc.raw), "app.contoso.com")
			if err != nil {
				t.Fatalf("ParseCertSpotterJSON error: %v", err)
			}
			if len(certs) != 1 {
				t.Fatalf("len(certs)=%d, want 1 merged entry (%+v)", len(certs), certs)
			}
			got := certs[0]
			if CanonicalSerial(got.Serial) != "4001" || got.TBSSHA256 != tbsHash || got.CertSHA256 != certHash || got.SeenAt != "2026-06-01T00:01:00Z" {
				t.Fatalf("merged=%+v, want canonical serial 4001, TBS/Cert hashes, and earliest SeenAt", got)
			}
		})
	}
}

func TestDedupeCTCertsConflictingSPKIVeto(t *testing.T) {
	tbs1 := strings.Repeat("1a", 32)
	cert1 := strings.Repeat("2b", 32)
	cert2 := strings.Repeat("3c", 32)
	pub1 := strings.Repeat("aa", 32)
	pub2 := strings.Repeat("bb", 32)

	t.Run("serial identity keeps conflicting pubkey_sha256 separate in both orderings", func(t *testing.T) {
		recA := CTCert{
			Names:        []string{"app.contoso.com"},
			Issuer:       "CN=E6, O=Let's Encrypt, C=US",
			Serial:       "4001",
			CertSHA256:   cert1,
			PubKeySHA256: pub1,
			NotBefore:    "2026-06-01T00:00:00Z",
			NotAfter:     "2026-08-30T00:00:00Z",
			SeenAt:       "2026-06-01T00:01:00Z",
			Provider:     "certspotter",
		}
		recB := CTCert{
			Names:        []string{"app.contoso.com"},
			Issuer:       "CN=E6, O=Let's Encrypt, C=US",
			Serial:       "4001",
			CertSHA256:   cert2,
			PubKeySHA256: pub2,
			NotBefore:    "2026-06-01T00:00:00Z",
			NotAfter:     "2026-08-30T00:00:00Z",
			SeenAt:       "2026-06-01T00:02:00Z",
			Provider:     "certspotter",
		}
		for _, order := range [][]CTCert{{recA, recB}, {recB, recA}} {
			got := dedupeCTCerts(order)
			if len(got) != 2 {
				t.Fatalf("dedupeCTCerts len=%d, want 2 (%+v)", len(got), got)
			}
		}

		rawA := `{"dns_names":["app.contoso.com"],"not_before":"2026-06-01T00:00:00Z","not_after":"2026-08-30T00:00:00Z","seen_at":"2026-06-01T00:01:00Z","serial_number":"4001","cert_sha256":"` + cert1 + `","pubkey_sha256":"` + pub1 + `","issuer":{"name":"C=US, O=Let's Encrypt"}}`
		rawB := `{"dns_names":["app.contoso.com"],"not_before":"2026-06-01T00:00:00Z","not_after":"2026-08-30T00:00:00Z","seen_at":"2026-06-01T00:02:00Z","serial_number":"4001","cert_sha256":"` + cert2 + `","pubkey_sha256":"` + pub2 + `","issuer":{"name":"C=US, O=Let's Encrypt"}}`
		for _, raw := range []string{"[" + rawA + "," + rawB + "]", "[" + rawB + "," + rawA + "]"} {
			parsed, err := ParseCertSpotterJSON([]byte(raw), "app.contoso.com")
			if err != nil {
				t.Fatalf("ParseCertSpotterJSON error: %v", err)
			}
			if len(parsed) != 2 {
				t.Fatalf("parsed len=%d, want 2 (%+v)", len(parsed), parsed)
			}
		}
		if ctCertID(recA) == ctCertID(recB) {
			t.Fatal("expected distinct ctCertID values when pubkey_sha256 conflicts")
		}
	})

	t.Run("missing-TBS fallback keeps conflicting pubkey_sha256 separate in both orderings", func(t *testing.T) {
		recWithTBS := CTCert{
			Names:        []string{"app.contoso.com"},
			Issuer:       "CN=E6, O=Let's Encrypt, C=US",
			Serial:       "4001",
			CertSHA256:   cert1,
			TBSSHA256:    tbs1,
			PubKeySHA256: pub1,
			NotBefore:    "2026-06-01T00:00:00Z",
			NotAfter:     "2026-08-30T00:00:00Z",
			SeenAt:       "2026-06-01T00:01:00Z",
			Provider:     "certspotter",
		}
		recMissingTBS := CTCert{
			Names:        []string{"app.contoso.com"},
			Issuer:       "CN=E6, O=Let's Encrypt, C=US",
			Serial:       "4001",
			CertSHA256:   cert2,
			PubKeySHA256: pub2,
			NotBefore:    "2026-06-01T00:00:00Z",
			NotAfter:     "2026-08-30T00:00:00Z",
			SeenAt:       "2026-06-01T00:02:00Z",
			Provider:     "certspotter",
		}
		for _, order := range [][]CTCert{{recWithTBS, recMissingTBS}, {recMissingTBS, recWithTBS}} {
			got := dedupeCTCerts(order)
			if len(got) != 2 {
				t.Fatalf("dedupeCTCerts len=%d, want 2 (%+v)", len(got), got)
			}
		}

		rawA := `{"dns_names":["app.contoso.com"],"not_before":"2026-06-01T00:00:00Z","not_after":"2026-08-30T00:00:00Z","seen_at":"2026-06-01T00:01:00Z","serial_number":"4001","cert_sha256":"` + cert1 + `","tbs_sha256":"` + tbs1 + `","pubkey_sha256":"` + pub1 + `","issuer":{"name":"C=US, O=Let's Encrypt"}}`
		rawB := `{"dns_names":["app.contoso.com"],"not_before":"2026-06-01T00:00:00Z","not_after":"2026-08-30T00:00:00Z","seen_at":"2026-06-01T00:02:00Z","serial_number":"4001","cert_sha256":"` + cert2 + `","pubkey_sha256":"` + pub2 + `","issuer":{"name":"C=US, O=Let's Encrypt"}}`
		for _, raw := range []string{"[" + rawA + "," + rawB + "]", "[" + rawB + "," + rawA + "]"} {
			parsed, err := ParseCertSpotterJSON([]byte(raw), "app.contoso.com")
			if err != nil {
				t.Fatalf("ParseCertSpotterJSON error: %v", err)
			}
			if len(parsed) != 2 {
				t.Fatalf("parsed len=%d, want 2 (%+v)", len(parsed), parsed)
			}
		}
	})

	t.Run("compatible SPKI still merges cleanly in both orderings", func(t *testing.T) {
		samePubA := CTCert{
			Names:        []string{"app.contoso.com"},
			Issuer:       "CN=E6, O=Let's Encrypt, C=US",
			Serial:       "4001",
			TBSSHA256:    tbs1,
			PubKeySHA256: pub1,
			NotBefore:    "2026-06-01T00:00:00Z",
			NotAfter:     "2026-08-30T00:00:00Z",
			SeenAt:       "2026-06-01T00:01:00Z",
			Provider:     "certspotter",
		}
		samePubB := CTCert{
			Names:        []string{"app.contoso.com"},
			Issuer:       "CN=E6, O=Let's Encrypt, C=US",
			Serial:       "4001",
			CertSHA256:   cert1,
			PubKeySHA256: pub1,
			NotBefore:    "2026-06-01T00:00:00Z",
			NotAfter:     "2026-08-30T00:00:00Z",
			SeenAt:       "2026-06-01T00:03:00Z",
			Provider:     "certspotter",
		}
		missingPubB := samePubB
		missingPubB.PubKeySHA256 = ""
		for _, pair := range [][]CTCert{{samePubA, samePubB}, {samePubB, samePubA}, {samePubA, missingPubB}, {missingPubB, samePubA}} {
			got := dedupeCTCerts(pair)
			if len(got) != 1 || got[0].PubKeySHA256 != pub1 || got[0].TBSSHA256 != tbs1 || got[0].CertSHA256 != cert1 {
				t.Fatalf("merged=%+v, want 1 merged cert preserving all metadata", got)
			}
		}
	})
}
