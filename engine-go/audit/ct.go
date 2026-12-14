package audit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

const (
	defaultCertspotterURL = "https://api.certspotter.com/v1/issuances"
	defaultCrtShURL       = "https://crt.sh/"
	defaultCTTimeout      = 8 * time.Second
	minCTTimeout          = time.Second
	maxCTTimeout          = 30 * time.Second
	defaultCTMaxBodyBytes = 4 << 20 // 4 MiB
	maxCTCertsPerHost     = 200
	maxCTIssuerLen        = 1024
	ctUserAgent           = "CertTide-CLI/0.2 (+https://certtide.app)"
)

var (
	ctTimestampRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$`)
	ctSerialHexRe = regexp.MustCompile(`^[0-9a-f]+$`)
)

// CTCert is one normalized, non-secret certificate issuance record from CT.
type CTCert struct {
	Names        []string `json:"names"`
	Issuer       string   `json:"issuer"`
	Serial       string   `json:"serial,omitempty"`
	CertSHA256   string   `json:"certSha256,omitempty"`
	TBSSHA256    string   `json:"tbsSha256,omitempty"`
	PubKeySHA256 string   `json:"pubkeySha256,omitempty"`
	NotBefore    string   `json:"notBefore"`
	NotAfter     string   `json:"notAfter"`
	SeenAt       string   `json:"seenAt"`
	Provider     string   `json:"provider"`
}

// CTFetcher retrieves deduplicated CT certificates matching hostname.
type CTFetcher interface {
	Fetch(ctx context.Context, hostname string) ([]CTCert, string, error)
}

// HTTPCTClient fetches public CT history over pinned HTTPS using Certspotter v1
// first and crt.sh as fallback.
type HTTPCTClient struct {
	CertspotterBaseURL string
	CrtShBaseURL       string
	Resolver           tlsprobe.Resolver
	DialContext        tlsprobe.DialContextFunc
	RootCAs            *x509.CertPool
	Timeout            time.Duration
	MaxBodyBytes       int64
}

func (c *HTTPCTClient) withDefaults() HTTPCTClient {
	out := HTTPCTClient{}
	if c != nil {
		out = *c
	}
	if out.CertspotterBaseURL == "" {
		out.CertspotterBaseURL = defaultCertspotterURL
	}
	if out.CrtShBaseURL == "" {
		out.CrtShBaseURL = defaultCrtShURL
	}
	if out.Resolver == nil {
		out.Resolver = net.DefaultResolver
	}
	if out.DialContext == nil {
		out.DialContext = ctPublicDialContext
	}
	if out.Timeout <= 0 {
		out.Timeout = defaultCTTimeout
	} else if out.Timeout < minCTTimeout {
		out.Timeout = minCTTimeout
	} else if out.Timeout > maxCTTimeout {
		out.Timeout = maxCTTimeout
	}
	if out.MaxBodyBytes <= 0 {
		out.MaxBodyBytes = defaultCTMaxBodyBytes
	}
	return out
}

func ctPublicDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			if !tlsprobe.IsPublicIP(ap.Addr()) {
				return errors.New("blocked non-public ip")
			}
			return nil
		},
	}
	return d.DialContext(ctx, network, addr)
}

// Fetch tries Certspotter v1 first, then crt.sh on failure.
func (c *HTTPCTClient) Fetch(ctx context.Context, hostname string) ([]CTCert, string, error) {
	cfg := c.withDefaults()
	norm, err := tlsprobe.NormalizeHostname(hostname)
	if err != nil {
		return nil, "", errors.New("invalid_hostname")
	}

	if certs, err := cfg.fetchCertspotter(ctx, norm); err == nil {
		return certs, "certspotter", nil
	}
	if certs, err := cfg.fetchCrtSh(ctx, norm); err == nil {
		return certs, "crt.sh", nil
	}
	return nil, "", errors.New("ct_unavailable")
}

func (c HTTPCTClient) fetchCertspotter(ctx context.Context, hostname string) ([]CTCert, error) {
	u, err := url.Parse(c.CertspotterBaseURL)
	if err != nil {
		return nil, errors.New("invalid_ct_url")
	}
	q := u.Query()
	q.Set("domain", hostname)
	q.Set("match_wildcards", "true")
	q.Add("expand", "dns_names")
	q.Add("expand", "issuer")
	u.RawQuery = q.Encode()

	body, err := c.fetchJSONBytes(ctx, u.String())
	if err != nil {
		return nil, err
	}
	return ParseCertSpotterJSON(body, hostname)
}

func (c HTTPCTClient) fetchCrtSh(ctx context.Context, hostname string) ([]CTCert, error) {
	u, err := url.Parse(c.CrtShBaseURL)
	if err != nil {
		return nil, errors.New("invalid_ct_url")
	}
	q := u.Query()
	q.Set("q", hostname)
	q.Set("output", "json")
	u.RawQuery = q.Encode()

	body, err := c.fetchJSONBytes(ctx, u.String())
	if err != nil {
		return nil, err
	}
	return ParseCrtShJSON(body, hostname)
}

var errCTRedirect = errors.New("redirect_refused")

func (c HTTPCTClient) fetchJSONBytes(ctx context.Context, rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("invalid_ct_url")
	}
	ctHost := u.Hostname()
	if _, err := tlsprobe.NormalizeHostname(ctHost); err != nil {
		return nil, errors.New("invalid_ct_host")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	addrs, err := c.Resolver.LookupNetIP(reqCtx, "ip", ctHost)
	if err != nil {
		return nil, errors.New("ct_dns_failed")
	}
	public := filterPublicIPs(addrs)
	if len(public) == 0 {
		return nil, errors.New("ct_no_public_ip")
	}

	var lastErr error = errors.New("ct_fetch_failed")
	for _, ip := range public {
		body, err := c.fetchFromIP(reqCtx, u, ctHost, port, ip)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if errors.Is(err, context.DeadlineExceeded) || reqCtx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (c HTTPCTClient) fetchFromIP(ctx context.Context, u *url.URL, ctHost, port string, ip netip.Addr) ([]byte, error) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return c.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		},
		TLSClientConfig: &tls.Config{
			ServerName: ctHost,
			MinVersion: tls.VersionTLS12,
			RootCAs:    c.RootCAs,
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   c.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errCTRedirect
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid_ct_request")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", ctUserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("ct_request_failed")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ct_http_%d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.MaxBodyBytes+1))
	if err != nil {
		return nil, errors.New("ct_read_failed")
	}
	if int64(len(body)) > c.MaxBodyBytes {
		return nil, errors.New("ct_response_too_large")
	}
	return body, nil
}

func filterPublicIPs(addrs []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		a = a.Unmap()
		if !tlsprobe.IsPublicIP(a) {
			continue
		}
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Is4() != out[j].Is4() {
			return out[i].Is4()
		}
		return out[i].Compare(out[j]) < 0
	})
	return out
}

// CanonicalSerial reduces normalized hex serials across zero-padded variants.
func CanonicalSerial(serial string) string {
	norm, ok := normalizeCTSerial(serial)
	if !ok {
		return ""
	}
	for len(norm) > 2 && strings.HasPrefix(norm, "00") {
		norm = norm[2:]
	}
	return norm
}

func normalizeCTSerial(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "0x")
	s = strings.NewReplacer(":", "", " ", "", "-", "").Replace(s)
	if s == "" || !ctSerialHexRe.MatchString(s) {
		return "", false
	}
	if _, err := hex.DecodeString(func() string {
		if len(s)%2 == 1 {
			return "0" + s
		}
		return s
	}()); err != nil {
		return "", false
	}
	if len(s)%2 == 1 {
		s = "0" + s
	}
	if len(s) > 128 {
		s = s[:128]
	}
	return s, true
}

func isSHA256Hex(s string) bool {
	return len(s) == 64 && ctSerialHexRe.MatchString(s)
}

func normalizeCTSHA256(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "0x")
	s = strings.NewReplacer(":", "", " ", "", "-", "").Replace(s)
	if !isSHA256Hex(s) {
		return "", false
	}
	return s, true
}

func ctIdentity(c CTCert) string {
	if tbs, ok := normalizeCTSHA256(c.TBSSHA256); ok {
		return "tbs:" + tbs
	}
	if canon := CanonicalSerial(c.Serial); canon != "" {
		return "serial:" + canon
	}
	if cert, ok := normalizeCTSHA256(c.CertSHA256); ok {
		return "cert:" + cert
	}
	return ""
}

func normalizeCTTimestamp(raw string) (string, bool) {
	m := ctTimestampRe.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return "", false
	}
	suffix := m[2]
	if suffix == "" {
		suffix = "Z"
	}
	if len(suffix) == 5 && (suffix[0] == '+' || suffix[0] == '-') {
		suffix = suffix[:3] + ":" + suffix[3:]
	}
	suffix = strings.ToUpper(suffix)
	t, err := time.Parse(time.RFC3339, m[1]+suffix)
	if err != nil {
		return "", false
	}
	return t.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z"), true
}

func normalizeCTIssuer(raw string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	s := strings.TrimSpace(b.String())
	if s == "" {
		return "", false
	}
	if strings.HasPrefix(s, "/") {
		parts := strings.Split(s[1:], "/")
		clean := make([]string, 0, len(parts))
		validDN := true
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if !strings.Contains(p, "=") {
				validDN = false
				break
			}
			clean = append(clean, p)
		}
		if validDN && len(clean) > 0 {
			s = strings.Join(clean, ", ")
		}
	}
	if len(s) > maxCTIssuerLen {
		s = s[:maxCTIssuerLen]
	}
	return s, true
}

// ParseCertSpotterJSON extracts normalized certificates matching hostname from
// Certspotter v1 JSON.
func ParseCertSpotterJSON(data []byte, hostname string) ([]CTCert, error) {
	target, err := tlsprobe.NormalizeHostname(hostname)
	if err != nil {
		return nil, errors.New("invalid_hostname")
	}
	type issuerObj struct {
		Name string `json:"name"`
	}
	type rawEntry struct {
		DNSNames     []string        `json:"dns_names"`
		NotBefore    string          `json:"not_before"`
		NotAfter     string          `json:"not_after"`
		SeenAt       string          `json:"seen_at"`
		SerialNumber string          `json:"serial_number"`
		CertSHA256   string          `json:"cert_sha256"`
		TBSSHA256    string          `json:"tbs_sha256"`
		PubKeySHA256 string          `json:"pubkey_sha256"`
		Issuer       json.RawMessage `json:"issuer"`
	}
	var entries []rawEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, errors.New("invalid_ct_json")
	}

	out := make([]CTCert, 0, len(entries))
	for _, e := range entries {
		names := collectSANs(e.DNSNames)
		if !sansMatchHost(names, target) {
			continue
		}
		nb, okNB := normalizeCTTimestamp(e.NotBefore)
		na, okNA := normalizeCTTimestamp(e.NotAfter)
		if !okNB || !okNA || na <= nb {
			continue
		}
		seenAt, okSeen := normalizeCTTimestamp(e.SeenAt)
		if !okSeen {
			seenAt = nb
		}
		var issuerRaw string
		var obj issuerObj
		if err := json.Unmarshal(e.Issuer, &obj); err == nil && obj.Name != "" {
			issuerRaw = obj.Name
		} else {
			_ = json.Unmarshal(e.Issuer, &issuerRaw)
		}
		issuer, okIssuer := normalizeCTIssuer(issuerRaw)
		if !okIssuer {
			continue
		}
		serial, okSerial := normalizeCTSerial(e.SerialNumber)
		certSHA, okCertSHA := normalizeCTSHA256(e.CertSHA256)
		tbsSHA, okTBSSHA := normalizeCTSHA256(e.TBSSHA256)
		pubKeySHA, _ := normalizeCTSHA256(e.PubKeySHA256)
		if !okSerial && !okCertSHA && !okTBSSHA {
			continue
		}
		out = append(out, CTCert{
			Names:        names,
			Issuer:       issuer,
			Serial:       serial,
			CertSHA256:   certSHA,
			TBSSHA256:    tbsSHA,
			PubKeySHA256: pubKeySHA,
			NotBefore:    nb,
			NotAfter:     na,
			SeenAt:       seenAt,
			Provider:     "certspotter",
		})
	}
	return dedupeCTCerts(out), nil
}

// ParseCrtShJSON extracts normalized certificates matching hostname from
// crt.sh JSON output.
func ParseCrtShJSON(data []byte, hostname string) ([]CTCert, error) {
	target, err := tlsprobe.NormalizeHostname(hostname)
	if err != nil {
		return nil, errors.New("invalid_hostname")
	}
	type rawEntry struct {
		NameValue      string `json:"name_value"`
		CommonName     string `json:"common_name"`
		IssuerName     string `json:"issuer_name"`
		SerialNumber   string `json:"serial_number"`
		NotBefore      string `json:"not_before"`
		NotAfter       string `json:"not_after"`
		EntryTimestamp string `json:"entry_timestamp"`
	}
	var entries []rawEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, errors.New("invalid_ct_json")
	}

	out := make([]CTCert, 0, len(entries))
	for _, e := range entries {
		lines := append(strings.Split(e.NameValue, "\n"), strings.Split(e.CommonName, "\n")...)
		names := collectSANs(lines)
		if !sansMatchHost(names, target) {
			continue
		}
		nb, okNB := normalizeCTTimestamp(e.NotBefore)
		na, okNA := normalizeCTTimestamp(e.NotAfter)
		if !okNB || !okNA || na <= nb {
			continue
		}
		seenAt, okSeen := normalizeCTTimestamp(e.EntryTimestamp)
		if !okSeen {
			seenAt = nb
		}
		issuer, okIssuer := normalizeCTIssuer(e.IssuerName)
		if !okIssuer {
			continue
		}
		serial, okSerial := normalizeCTSerial(e.SerialNumber)
		if !okSerial {
			continue
		}
		out = append(out, CTCert{
			Names:     names,
			Issuer:    issuer,
			Serial:    serial,
			NotBefore: nb,
			NotAfter:  na,
			SeenAt:    seenAt,
			Provider:  "crt.sh",
		})
	}
	return dedupeCTCerts(out), nil
}

func collectSANs(candidates []string) []string {
	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, raw := range candidates {
		raw = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if raw == "" {
			continue
		}
		wildcard := false
		host := raw
		if strings.HasPrefix(raw, "*.") {
			wildcard = true
			host = raw[2:]
		}
		norm, err := tlsprobe.NormalizeHostname(host)
		if err != nil {
			continue
		}
		entry := norm
		if wildcard {
			entry = "*." + norm
		}
		if _, ok := seen[entry]; ok {
			continue
		}
		seen[entry] = struct{}{}
		out = append(out, entry)
	}
	sort.Strings(out)
	return out
}

func sansMatchHost(sans []string, hostname string) bool {
	for _, san := range sans {
		if san == hostname {
			return true
		}
		if strings.HasPrefix(san, "*.") {
			base := san[2:]
			if strings.HasSuffix(hostname, "."+base) {
				prefix := strings.TrimSuffix(hostname, "."+base)
				if prefix != "" && !strings.Contains(prefix, ".") {
					return true
				}
			}
		}
	}
	return false
}

func mergeCTCert(prev, next CTCert) CTCert {
	merged := prev
	if merged.SeenAt == "" || (next.SeenAt != "" && next.SeenAt < merged.SeenAt) {
		merged.SeenAt = next.SeenAt
	}
	if merged.Serial == "" && next.Serial != "" {
		merged.Serial = next.Serial
	}
	if merged.CertSHA256 == "" && next.CertSHA256 != "" {
		merged.CertSHA256 = next.CertSHA256
	}
	if merged.TBSSHA256 == "" && next.TBSSHA256 != "" {
		merged.TBSSHA256 = next.TBSSHA256
	}
	if merged.PubKeySHA256 == "" && next.PubKeySHA256 != "" {
		merged.PubKeySHA256 = next.PubKeySHA256
	}
	return merged
}

func conflictingTBS(a, b CTCert) bool {
	aTBS, okA := normalizeCTSHA256(a.TBSSHA256)
	bTBS, okB := normalizeCTSHA256(b.TBSSHA256)
	return okA && okB && aTBS != bTBS
}

func conflictingPubKey(a, b CTCert) bool {
	aKey, okA := normalizeCTSHA256(a.PubKeySHA256)
	bKey, okB := normalizeCTSHA256(b.PubKeySHA256)
	return okA && okB && aKey != bKey
}

func canMergeCTCert(a, b CTCert) bool {
	return !conflictingTBS(a, b) && !conflictingPubKey(a, b)
}

func ctSortKey(c CTCert) string {
	pubKey, _ := normalizeCTSHA256(c.PubKeySHA256)
	certSHA, _ := normalizeCTSHA256(c.CertSHA256)
	return ctIdentity(c) + "\x00" + pubKey + "\x00" + CanonicalSerial(c.Serial) + "\x00" + certSHA
}

func dedupeCTCerts(certs []CTCert) []CTCert {
	ordered := append([]CTCert(nil), certs...)
	sort.Slice(ordered, func(i, j int) bool {
		_, iTBS := normalizeCTSHA256(ordered[i].TBSSHA256)
		_, jTBS := normalizeCTSHA256(ordered[j].TBSSHA256)
		if iTBS != jTBS {
			return iTBS
		}
		_, iPub := normalizeCTSHA256(ordered[i].PubKeySHA256)
		_, jPub := normalizeCTSHA256(ordered[j].PubKeySHA256)
		if iPub != jPub {
			return iPub
		}
		ki, kj := ctSortKey(ordered[i]), ctSortKey(ordered[j])
		if ki != kj {
			return ki < kj
		}
		return ordered[i].SeenAt < ordered[j].SeenAt
	})

	stage1 := make([]CTCert, 0, len(ordered))
	byKey := make(map[string][]int, len(ordered))
	for _, c := range ordered {
		key := canonicalSANKey(c.Names) + "\x00" + ctIdentity(c) + "\x00" + c.NotBefore + "\x00" + c.NotAfter
		mergedIdx := -1
		for _, idx := range byKey[key] {
			if canMergeCTCert(stage1[idx], c) {
				mergedIdx = idx
				break
			}
		}
		if mergedIdx >= 0 {
			stage1[mergedIdx] = mergeCTCert(stage1[mergedIdx], c)
			continue
		}
		byKey[key] = append(byKey[key], len(stage1))
		stage1 = append(stage1, c)
	}

	out := make([]CTCert, 0, len(stage1))
	bySerial := make(map[string][]int, len(stage1))
	for _, c := range stage1 {
		canon := CanonicalSerial(c.Serial)
		if canon == "" {
			out = append(out, c)
			continue
		}
		serialKey := canonicalSANKey(c.Names) + "\x00" + canon + "\x00" + c.NotBefore + "\x00" + c.NotAfter
		mergedIdx := -1
		for _, idx := range bySerial[serialKey] {
			if canMergeCTCert(out[idx], c) {
				mergedIdx = idx
				break
			}
		}
		if mergedIdx >= 0 {
			out[mergedIdx] = mergeCTCert(out[mergedIdx], c)
			continue
		}
		bySerial[serialKey] = append(bySerial[serialKey], len(out))
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NotBefore != out[j].NotBefore {
			return out[i].NotBefore > out[j].NotBefore
		}
		if out[i].SeenAt != out[j].SeenAt {
			return out[i].SeenAt > out[j].SeenAt
		}
		return ctSortKey(out[i]) < ctSortKey(out[j])
	})
	if len(out) > maxCTCertsPerHost {
		out = out[:maxCTCertsPerHost]
	}
	return out
}
