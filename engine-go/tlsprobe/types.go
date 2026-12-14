package tlsprobe

// Bounded error categories. These are the only values ever emitted in the
// Error fields of ProbeResponse or IPProbeResult.
const (
	ErrBlockedNonPublicIP = "blocked_non_public_ip"
	ErrDNSFailed          = "dns_failed"
	ErrNoAddresses        = "no_addresses"
	ErrDialTimeout        = "dial_timeout"
	ErrDialFailed         = "dial_failed"
	ErrHandshakeTimeout   = "handshake_timeout"
	ErrHandshakeFailed    = "handshake_failed"
	ErrNoPeerCertificates = "no_peer_certificates"
	ErrInternal           = "internal_error"
)

// CertMetadata is public certificate metadata only. Never include private keys
// or raw PEMs.
type CertMetadata struct {
	ID                 string   `json:"id"`
	Names              []string `json:"names"`
	IPSANs             []string `json:"ipSans,omitempty"`
	Subject            string   `json:"subject"`
	Issuer             string   `json:"issuer"`
	NotBefore          string   `json:"notBefore"`
	NotAfter           string   `json:"notAfter"`
	Serial             string   `json:"serial"`
	AKI                string   `json:"aki,omitempty"`
	SKI                string   `json:"ski,omitempty"`
	KeyAlgorithm       string   `json:"keyAlgorithm"`
	KeyBits            int      `json:"keyBits,omitempty"`
	SignatureAlgorithm string   `json:"signatureAlgorithm"`
	IsCA               bool     `json:"isCA"`
	TBSSHA256          string   `json:"-"`
	PubKeySHA256       string   `json:"-"`
}

// IPProbeResult describes one resolved address. Pointer bools/ints are used so
// blocked or undialled results omit chain and TLS fields instead of emitting
// false zeros that look like failed verification.
type IPProbeResult struct {
	IP            string   `json:"ip"`
	Family        string   `json:"family"` // "ipv4" or "ipv6"
	Dialed        bool     `json:"dialed"`
	ObservedAt    string   `json:"observedAt"`
	CertID        string   `json:"certId,omitempty"`
	ChainCertIDs  []string `json:"chainCertIds,omitempty"`
	ChainValid    *bool    `json:"chainValid,omitempty"`
	HostnameValid *bool    `json:"hostnameValid,omitempty"`
	TLSVersion    string   `json:"tlsVersion,omitempty"`
	CipherSuite   string   `json:"cipherSuite,omitempty"`
	ALPN          string   `json:"alpn,omitempty"`
	OCSPStapled   *bool    `json:"ocspStapled,omitempty"`
	SCTCount      *int     `json:"sctCount,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// ProbeResponse is the shared JSON shape used by the CLI and HTTP server.
type ProbeResponse struct {
	Hostname            string          `json:"hostname"`
	Port                int             `json:"port"`
	ObservedAt          string          `json:"observedAt"`
	Certs               []CertMetadata  `json:"certs"`
	IPs                 []IPProbeResult `json:"ips"`
	ResolvedNonPublicIP *bool           `json:"resolvedNonPublicIp,omitempty"`
	IPsTruncated        bool            `json:"ipsTruncated,omitempty"`
	Error               string          `json:"error,omitempty"`
}

// ProbeRequest is the HTTP server request body.
type ProbeRequest struct {
	Hostname string `json:"hostname"`
	Port     int    `json:"port"`
	Timeout  string `json:"timeout,omitempty"` // Go duration, e.g. "10s"
}
