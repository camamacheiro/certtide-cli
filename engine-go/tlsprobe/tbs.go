package tlsprobe

import (
	"crypto/x509"
	"encoding/asn1"
)

var (
	oidCTEmbeddedSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	oidCTPoison          = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}
)

// CanonicalTBSSHA256 returns the lowercase SHA-256 hex digest of cert's RFC 6962
// TBSCertificate bytes with any embedded SCT list (1.3.6.1.4.1.11129.2.4.2) and
// CT precertificate poison (1.3.6.1.4.1.11129.2.4.3) extensions stripped so a
// precertificate and its final leaf certificate produce identical digests.
func CanonicalTBSSHA256(cert *x509.Certificate) string {
	if cert == nil || len(cert.RawTBSCertificate) == 0 {
		return ""
	}
	stripped := stripCTExtensionsFromTBS(cert.RawTBSCertificate)
	return sha256Hex(stripped)
}

func stripCTExtensionsFromTBS(rawTBS []byte) []byte {
	var tbsFields []asn1.RawValue
	rest, err := asn1.Unmarshal(rawTBS, &tbsFields)
	if err != nil || len(rest) != 0 {
		return rawTBS
	}

	extFieldIdx := -1
	for i, field := range tbsFields {
		if field.Class == asn1.ClassContextSpecific && field.Tag == 3 && field.IsCompound {
			extFieldIdx = i
			break
		}
	}
	if extFieldIdx < 0 {
		return rawTBS
	}

	var exts []asn1.RawValue
	rest, err = asn1.Unmarshal(tbsFields[extFieldIdx].Bytes, &exts)
	if err != nil || len(rest) != 0 {
		return rawTBS
	}

	kept := make([]asn1.RawValue, 0, len(exts))
	removed := false
	for _, ext := range exts {
		var extOID asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(ext.Bytes, &extOID); err == nil &&
			(extOID.Equal(oidCTEmbeddedSCTList) || extOID.Equal(oidCTPoison)) {
			removed = true
			continue
		}
		kept = append(kept, ext)
	}
	if !removed {
		return rawTBS
	}

	if len(kept) == 0 {
		tbsFields = append(tbsFields[:extFieldIdx], tbsFields[extFieldIdx+1:]...)
	} else {
		keptSeq, err := asn1.Marshal(kept)
		if err != nil {
			return rawTBS
		}
		tbsFields[extFieldIdx] = asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        3,
			IsCompound: true,
			Bytes:      keptSeq,
		}
	}

	rebuilt, err := asn1.Marshal(tbsFields)
	if err != nil {
		return rawTBS
	}
	return rebuilt
}
