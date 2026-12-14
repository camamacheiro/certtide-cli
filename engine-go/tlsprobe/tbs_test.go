package tlsprobe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestCanonicalTBSSHA256MatchesPrecertAndLeafAndStaysInternalToJSON(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA", Organization: []string{"Let's Encrypt"}},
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

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	nb := now.Add(-10 * 24 * time.Hour)
	na := now.Add(80 * 24 * time.Hour)

	precertTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0x123456),
		Subject:               pkix.Name{CommonName: "precert.contoso.com"},
		DNSNames:              []string{"precert.contoso.com"},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{
			Id:       oidCTPoison,
			Critical: true,
			Value:    []byte{0x05, 0x00}, // ASN.1 NULL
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

	sctPayload, err := asn1.Marshal([]byte("synthetic-sct-list"))
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0x123456),
		Subject:               pkix.Name{CommonName: "precert.contoso.com"},
		DNSNames:              []string{"precert.contoso.com"},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{
			Id:       oidCTEmbeddedSCTList,
			Critical: false,
			Value:    sctPayload,
		}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	rekeyedTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0x123456),
		Subject:               pkix.Name{CommonName: "precert.contoso.com"},
		DNSNames:              []string{"precert.contoso.com"},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	rekeyedDER, err := x509.CreateCertificate(rand.Reader, rekeyedTmpl, caCert, &otherKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	rekeyed, err := x509.ParseCertificate(rekeyedDER)
	if err != nil {
		t.Fatal(err)
	}

	precertMeta := CertMetadataFromCert(precert)
	leafMeta := CertMetadataFromCert(leaf)
	rekeyedMeta := CertMetadataFromCert(rekeyed)

	if precertMeta.ID == leafMeta.ID {
		t.Fatalf("expected precert and leaf DER hashes to differ (%s)", precertMeta.ID)
	}
	if len(precertMeta.TBSSHA256) != 64 || precertMeta.TBSSHA256 != leafMeta.TBSSHA256 {
		t.Fatalf("precert TBS=%q vs leaf TBS=%q, want identical 64-hex RFC 6962 digest", precertMeta.TBSSHA256, leafMeta.TBSSHA256)
	}
	if len(precertMeta.PubKeySHA256) != 64 || precertMeta.PubKeySHA256 != leafMeta.PubKeySHA256 {
		t.Fatalf("precert PubKey=%q vs leaf PubKey=%q, want identical 64-hex SPKI digest", precertMeta.PubKeySHA256, leafMeta.PubKeySHA256)
	}
	if rekeyedMeta.TBSSHA256 == leafMeta.TBSSHA256 {
		t.Fatalf("expected rekeyed cert TBS digest %q to differ from leaf %q", rekeyedMeta.TBSSHA256, leafMeta.TBSSHA256)
	}
	if rekeyedMeta.PubKeySHA256 == leafMeta.PubKeySHA256 {
		t.Fatalf("expected rekeyed cert SPKI digest %q to differ from leaf %q", rekeyedMeta.PubKeySHA256, leafMeta.PubKeySHA256)
	}

	encoded, err := json.Marshal(leafMeta)
	if err != nil {
		t.Fatal(err)
	}
	rawJSON := strings.ToLower(string(encoded))
	if strings.Contains(rawJSON, "tbssha256") || strings.Contains(rawJSON, "pubkeysha256") {
		t.Fatalf("internal digest fields must stay omitted from CertMetadata JSON: %s", encoded)
	}
}
