package tlsprobe

import (
	"context"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultMaxIPs      = 16
	maxMaxIPs          = 32
	defaultConcurrency = 4
	maxConcurrency     = 16
	defaultTimeout     = 10 * time.Second
	minTimeout         = time.Second
	maxTimeout         = 30 * time.Second

	timestampLayout = "2006-01-02T15:04:05Z"
)

// Resolver resolves a hostname to all of its A and AAAA addresses.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialContextFunc connects to an already validated and pinned IP address.
type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Prober inspects the TLS certificates presented by a hostname. All fields are
// optional; NewProber and Probe apply safe defaults.
type Prober struct {
	Resolver       Resolver
	DialContext    DialContextFunc
	RootCAs        *x509.CertPool
	Now            func() time.Time
	MaxIPs         int
	Concurrency    int
	DefaultTimeout time.Duration
	// AllowPrivateIPs lets the on-prem agent probe RFC 1918 and RFC 4193
	// addresses. Loopback, link-local (including cloud metadata), CGNAT,
	// multicast, unspecified and special-use ranges stay blocked. It defaults
	// to false, so the SaaS prober and the default CLI probe keep the
	// public-only policy. It also relaxes hostname validation to accept
	// single-label and reserved-suffix internal names.
	AllowPrivateIPs bool
}

// NewProber returns a copy of p with defaults and bounds applied.
func NewProber(p Prober) *Prober {
	return p.withDefaults()
}

func (p *Prober) withDefaults() *Prober {
	out := Prober{}
	if p != nil {
		out = *p
	}
	if out.Resolver == nil {
		out.Resolver = net.DefaultResolver
	}
	if out.DialContext == nil {
		out.DialContext = dialContext(out.AllowPrivateIPs)
	}
	if out.Now == nil {
		out.Now = time.Now
	}
	out.MaxIPs = clampMaxIPs(out.MaxIPs)
	out.Concurrency = clampConcurrency(out.Concurrency)
	out.DefaultTimeout = clampTimeout(out.DefaultTimeout)
	return &out
}

func clampMaxIPs(v int) int {
	if v <= 0 {
		return defaultMaxIPs
	}
	if v > maxMaxIPs {
		return maxMaxIPs
	}
	return v
}

func clampConcurrency(v int) int {
	if v < 1 {
		return defaultConcurrency
	}
	if v > maxConcurrency {
		return maxConcurrency
	}
	return v
}

func clampTimeout(v time.Duration) time.Duration {
	if v <= 0 {
		return defaultTimeout
	}
	return clampRequestedTimeout(v)
}

func clampRequestedTimeout(v time.Duration) time.Duration {
	if v < minTimeout {
		return minTimeout
	}
	if v > maxTimeout {
		return maxTimeout
	}
	return v
}

// defaultDialContext is the public-only dialer used by the SaaS prober and the
// default CLI probe.
func defaultDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return dialContext(false)(ctx, network, addr)
}

func dialContext(allowPrivate bool) DialContextFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := &net.Dialer{
			KeepAlive: 30 * time.Second,
			Control: func(_, address string, _ syscall.RawConn) error {
				ap, err := netip.ParseAddrPort(address)
				if err != nil {
					return err
				}
				if !IsDialable(ap.Addr(), allowPrivate) {
					return errors.New("blocked non-public ip")
				}
				return nil
			},
		}
		return d.DialContext(ctx, network, addr)
	}
}

// Probe resolves hostname, rejects non-public addresses without dialling them,
// and inspects the certificates presented by each remaining IP. It returns a
// non-nil error only for an invalid hostname or port; DNS and per-IP failures
// are carried in the response's bounded error categories.
func (p *Prober) Probe(ctx context.Context, hostname string, port int, timeout time.Duration) (ProbeResponse, error) {
	p = p.withDefaults()

	name, err := NormalizeHostname(hostname)
	if p.AllowPrivateIPs {
		name, err = NormalizeInternalHostname(hostname)
	}
	if err != nil {
		return ProbeResponse{}, err
	}
	port, err = ValidatePort(port)
	if err != nil {
		return ProbeResponse{}, err
	}

	if timeout == 0 {
		timeout = p.DefaultTimeout
	}
	timeout = clampRequestedTimeout(timeout)

	now := p.Now().UTC()
	observedAt := formatTimestamp(now)
	resp := ProbeResponse{
		Hostname:   name,
		Port:       port,
		ObservedAt: observedAt,
		Certs:      []CertMetadata{},
		IPs:        []IPProbeResult{},
	}

	addrs, err := p.Resolver.LookupNetIP(ctx, "ip", name)
	if err != nil {
		resp.Error = ErrDNSFailed
		return resp, nil
	}

	unique := make([]netip.Addr, 0, len(addrs))
	seen := make(map[netip.Addr]struct{}, len(addrs))
	for _, addr := range addrs {
		if !addr.IsValid() {
			continue
		}
		addr = addr.Unmap()
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		unique = append(unique, addr)
	}

	sort.Slice(unique, func(i, j int) bool {
		a, b := unique[i], unique[j]
		if a.Is4() != b.Is4() {
			return a.Is4()
		}
		return a.Compare(b) < 0
	})

	if len(unique) == 0 {
		resp.Error = ErrNoAddresses
		return resp, nil
	}
	nonPublic := false
	for _, addr := range unique {
		if !IsPublicIP(addr) {
			nonPublic = true
			break
		}
	}
	resp.ResolvedNonPublicIP = &nonPublic
	if len(unique) > p.MaxIPs {
		resp.IPsTruncated = true
		unique = unique[:p.MaxIPs]
	}

	resp.IPs = make([]IPProbeResult, len(unique))
	chainCerts := make([][]CertMetadata, len(unique))

	type job struct {
		index int
		addr  netip.Addr
	}
	jobs := make(chan job)
	var wg sync.WaitGroup
	for i := 0; i < p.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				resp.IPs[j.index], chainCerts[j.index] = p.probeIP(ctx, j.addr, name, port, timeout, now)
			}
		}()
	}

	for i, addr := range unique {
		if !IsDialable(addr, p.AllowPrivateIPs) {
			resp.IPs[i] = IPProbeResult{
				IP:         addr.String(),
				Family:     addrFamily(addr),
				Dialed:     false,
				ObservedAt: observedAt,
				Error:      ErrBlockedNonPublicIP,
			}
			continue
		}
		jobs <- job{index: i, addr: addr}
	}
	close(jobs)
	wg.Wait()

	seenCert := make(map[string]struct{}, len(resp.IPs))
	for _, certs := range chainCerts {
		for _, cert := range certs {
			if _, ok := seenCert[cert.ID]; ok {
				continue
			}
			seenCert[cert.ID] = struct{}{}
			resp.Certs = append(resp.Certs, cert)
		}
	}

	return resp, nil
}

func (p *Prober) probeIP(parent context.Context, addr netip.Addr, hostname string, port int, timeout time.Duration, now time.Time) (IPProbeResult, []CertMetadata) {
	result := IPProbeResult{
		IP:         addr.String(),
		Family:     addrFamily(addr),
		Dialed:     true,
		ObservedAt: formatTimestamp(now),
	}

	ipctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	dialAddr := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	conn, err := p.DialContext(ipctx, "tcp", dialAddr)
	if err != nil {
		result.Error = dialErrorCategory(err, ipctx)
		return result, nil
	}

	// This is a passive certificate inspection probe, so the handshake must
	// complete even when the served certificate is expired, untrusted or issued
	// for a different hostname: those cases still return metadata instead of a
	// transport error. Chain and hostname validity are evaluated immediately
	// afterwards with leaf.Verify (no DNSName, so the check is independent of the
	// certificate's SANs) and leaf.VerifyHostname (which checks them explicitly).
	// InsecureSkipVerify still verifies the server's CertificateVerify signature;
	// it only lifts expiry, chain and hostname checks so they can be inspected below.
	cfg := &tls.Config{
		ServerName:         hostname,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		RootCAs:            p.RootCAs,
	}
	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.HandshakeContext(ipctx); err != nil {
		conn.Close()
		result.Error = handshakeErrorCategory(err, ipctx)
		return result, nil
	}

	state := tlsConn.ConnectionState()
	conn.Close()

	if len(state.PeerCertificates) == 0 {
		result.Error = ErrNoPeerCertificates
		return result, nil
	}

	leaf := state.PeerCertificates[0]
	_, leafID := certificateMetadata(leaf)
	result.CertID = leafID

	chainIDs := make([]string, 0, len(state.PeerCertificates))
	certs := make([]CertMetadata, 0, len(state.PeerCertificates))
	for i, cert := range state.PeerCertificates {
		meta, id := certificateMetadata(cert)
		if i > 0 && id == leafID {
			continue
		}
		chainIDs = append(chainIDs, id)
		certs = append(certs, meta)
	}
	result.ChainCertIDs = chainIDs

	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	verifyErr := func() error {
		_, err := leaf.Verify(x509.VerifyOptions{
			Roots:         p.RootCAs,
			Intermediates: intermediates,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		return err
	}()
	chainValid := verifyErr == nil
	result.ChainValid = &chainValid

	hostnameValid := leaf.VerifyHostname(hostname) == nil
	result.HostnameValid = &hostnameValid

	result.TLSVersion = tlsVersionName(state.Version)
	result.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	result.ALPN = state.NegotiatedProtocol

	ocspStapled := len(state.OCSPResponse) > 0
	result.OCSPStapled = &ocspStapled
	sctCount := len(state.SignedCertificateTimestamps)
	result.SCTCount = &sctCount

	return result, certs
}

func dialErrorCategory(err error, ctx context.Context) string {
	if isTimeout(err, ctx) {
		return ErrDialTimeout
	}
	return ErrDialFailed
}

func handshakeErrorCategory(err error, ctx context.Context) string {
	if isTimeout(err, ctx) {
		return ErrHandshakeTimeout
	}
	return ErrHandshakeFailed
}

func isTimeout(err error, ctx context.Context) bool {
	if errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func addrFamily(addr netip.Addr) string {
	if addr.Is4() {
		return "ipv4"
	}
	return "ipv6"
}

func formatTimestamp(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(timestampLayout)
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return ""
	}
}

func certificateMetadata(cert *x509.Certificate) (CertMetadata, string) {
	id := sha256Hex(cert.Raw)
	meta := CertMetadata{
		ID:                 id,
		Names:              normaliseNames(cert.DNSNames),
		IPSANs:             ipSANs(cert.IPAddresses),
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		NotBefore:          formatTimestamp(cert.NotBefore),
		NotAfter:           formatTimestamp(cert.NotAfter),
		Serial:             serialHex(cert.SerialNumber),
		AKI:                hex.EncodeToString(cert.AuthorityKeyId),
		SKI:                hex.EncodeToString(cert.SubjectKeyId),
		SignatureAlgorithm: signatureAlgorithmName(cert.SignatureAlgorithm),
		IsCA:               cert.IsCA,
		TBSSHA256:          CanonicalTBSSHA256(cert),
	}
	if len(cert.RawSubjectPublicKeyInfo) > 0 {
		meta.PubKeySHA256 = sha256Hex(cert.RawSubjectPublicKeyInfo)
	}
	meta.KeyAlgorithm, meta.KeyBits = keyAlgorithm(cert.PublicKey)
	return meta, id
}

// CertMetadataFromCert returns public metadata for a parsed certificate. It is
// the exported form of the internal extraction shared by the TLS prober and the
// SAML metadata parser; it never exposes private keys or raw certificate bytes.
func CertMetadataFromCert(cert *x509.Certificate) CertMetadata {
	meta, _ := certificateMetadata(cert)
	return meta
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func normaliseNames(names []string) []string {
	out := make([]string, 0, len(names))
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		name = strings.ToLower(name)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

func ipSANs(ips []net.IP) []string {
	if len(ips) == 0 {
		return nil
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		out = append(out, addr.Unmap().String())
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func serialHex(n *big.Int) string {
	if n == nil {
		return "00"
	}
	h := new(big.Int).Abs(n).Text(16)
	if h == "" {
		h = "0"
	}
	if len(h)%2 != 0 {
		h = "0" + h
	}
	return h
}

func keyAlgorithm(pub any) (string, int) {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		if key.N == nil {
			return "RSA", 0
		}
		return "RSA", key.N.BitLen()
	case *ecdsa.PublicKey:
		if key.Curve == nil {
			return "ECDSA", 0
		}
		return "ECDSA", key.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *dsa.PublicKey:
		if key.P == nil {
			return "DSA", 0
		}
		return "DSA", key.P.BitLen()
	default:
		return "", 0
	}
}

func signatureAlgorithmName(alg x509.SignatureAlgorithm) string {
	switch alg {
	case x509.MD2WithRSA:
		return "MD2-RSA"
	case x509.MD5WithRSA:
		return "MD5-RSA"
	case x509.SHA1WithRSA:
		return "SHA1-RSA"
	case x509.SHA256WithRSA:
		return "SHA256-RSA"
	case x509.SHA384WithRSA:
		return "SHA384-RSA"
	case x509.SHA512WithRSA:
		return "SHA512-RSA"
	case x509.DSAWithSHA1:
		return "DSA-SHA1"
	case x509.DSAWithSHA256:
		return "DSA-SHA256"
	case x509.ECDSAWithSHA1:
		return "ECDSA-SHA1"
	case x509.ECDSAWithSHA256:
		return "ECDSA-SHA256"
	case x509.ECDSAWithSHA384:
		return "ECDSA-SHA384"
	case x509.ECDSAWithSHA512:
		return "ECDSA-SHA512"
	case x509.SHA256WithRSAPSS:
		return "SHA256-RSAPSS"
	case x509.SHA384WithRSAPSS:
		return "SHA384-RSAPSS"
	case x509.SHA512WithRSAPSS:
		return "SHA512-RSAPSS"
	case x509.PureEd25519:
		return "Ed25519"
	default:
		return alg.String()
	}
}
