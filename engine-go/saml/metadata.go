// Package saml fetches and parses SAML 2.0 metadata over HTTPS with SSRF
// hardening. It exposes public certificate metadata only; raw PEM/DER bytes and
// raw upstream XML are never emitted.
package saml

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"strings"

	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

// Metadata is the public SAML metadata extracted from a metadata document.
type Metadata struct {
	EntityID       string          `json:"entityId"`
	ValidUntil     string          `json:"validUntil,omitempty"`
	KeyDescriptors []KeyDescriptor `json:"keyDescriptors"`
}

// KeyDescriptor is one signing/encryption certificate in the metadata.
type KeyDescriptor struct {
	// Use is "signing", "encryption", or "" when the XML omits the use
	// attribute (SAML 2.0 omits it when one certificate covers both).
	Use  string                `json:"use"`
	Cert tlsprobe.CertMetadata `json:"cert"`
}

type entityDescriptor struct {
	XMLName        xml.Name         `xml:"EntityDescriptor"`
	EntityID       string           `xml:"entityID,attr"`
	ValidUntil     string           `xml:"validUntil,attr"`
	IDP            []roleDescriptor `xml:"IDPSSODescriptor"`
	SP             []roleDescriptor `xml:"SPSSODescriptor"`
	Authn          []roleDescriptor `xml:"AuthnAuthorityDescriptor"`
	Attr           []roleDescriptor `xml:"AttributeAuthorityDescriptor"`
	PDP            []roleDescriptor `xml:"PDPDescriptor"`
	Role           []roleDescriptor `xml:"RoleDescriptor"`
	KeyDescriptors []keyDescriptor  `xml:"KeyDescriptor"`
}

type roleDescriptor struct {
	KeyDescriptors []keyDescriptor `xml:"KeyDescriptor"`
}

type keyDescriptor struct {
	Use     string    `xml:"use,attr"`
	KeyInfo []keyInfo `xml:"KeyInfo"`
}

type keyInfo struct {
	X509Data []x509Data `xml:"X509Data"`
}

type x509Data struct {
	X509Certificates []string `xml:"X509Certificate"`
}

func (d *entityDescriptor) allKeyDescriptors() []keyDescriptor {
	out := make([]keyDescriptor, 0, len(d.IDP)+len(d.SP)+len(d.Authn)+len(d.Attr)+len(d.PDP)+len(d.Role))
	for _, r := range d.IDP {
		out = append(out, r.KeyDescriptors...)
	}
	for _, r := range d.SP {
		out = append(out, r.KeyDescriptors...)
	}
	for _, r := range d.Authn {
		out = append(out, r.KeyDescriptors...)
	}
	for _, r := range d.Attr {
		out = append(out, r.KeyDescriptors...)
	}
	for _, r := range d.PDP {
		out = append(out, r.KeyDescriptors...)
	}
	for _, r := range d.Role {
		out = append(out, r.KeyDescriptors...)
	}
	out = append(out, d.KeyDescriptors...)
	return out
}

// Parse parses a SAML 2.0 metadata document and returns its public metadata.
// A malformed document returns ErrInvalidXML; a KeyDescriptor whose certificate
// does not parse is skipped (a descriptor that never names a certificate is
// omitted rather than erroring the whole document).
func Parse(data []byte) (Metadata, error) {
	var doc entityDescriptor
	if err := xml.Unmarshal(data, &doc); err != nil {
		return Metadata{}, ErrInvalidXML
	}
	if doc.EntityID == "" {
		return Metadata{}, ErrInvalidXML
	}
	out := Metadata{EntityID: doc.EntityID, ValidUntil: doc.ValidUntil}
	for _, kd := range doc.allKeyDescriptors() {
		for _, ki := range kd.KeyInfo {
			for _, xd := range ki.X509Data {
				for _, b64 := range xd.X509Certificates {
					cert, err := parseCert(b64)
					if err != nil {
						continue
					}
					out.KeyDescriptors = append(out.KeyDescriptors, KeyDescriptor{Use: kd.Use, Cert: cert})
				}
			}
		}
	}
	return out, nil
}

func parseCert(b64 string) (tlsprobe.CertMetadata, error) {
	der, err := base64.StdEncoding.DecodeString(stripWhitespace(b64))
	if err != nil {
		return tlsprobe.CertMetadata{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return tlsprobe.CertMetadata{}, err
	}
	return tlsprobe.CertMetadataFromCert(cert), nil
}

func stripWhitespace(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\r':
			return -1
		}
		return r
	}, s)
}
