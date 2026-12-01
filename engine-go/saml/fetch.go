package saml

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"syscall"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

// FetchError is a bounded, closed-set error category. Raw socket, resolver and
// HTTP-library strings are never surfaced.
type FetchError string

func (e FetchError) Error() string { return string(e) }

const (
	ErrInvalidURL      FetchError = "invalid_url"
	ErrDNSFailed       FetchError = "dns_failed"
	ErrNoPublicAddress FetchError = "no_public_address"
	ErrDialFailed      FetchError = "dial_failed"
	ErrTLSFailed       FetchError = "tls_failed"
	ErrHTTPFailed      FetchError = "http_failed"
	ErrRedirect        FetchError = "redirect_refused"
	ErrTimeout         FetchError = "timeout"
	ErrTooLarge        FetchError = "too_large"
	ErrInvalidXML      FetchError = "invalid_xml"
	ErrInternal        FetchError = "internal_error"
)

const (
	DefaultTimeout      = 10 * time.Second
	DefaultMaxBodyBytes = 1 << 20 // 1 MiB
)

// Client fetches SAML metadata over HTTPS with SSRF hardening. All fields are
// optional; Fetch applies safe defaults.
type Client struct {
	// Resolver resolves a hostname to its A/AAAA addresses.
	Resolver tlsprobe.Resolver
	// DialContext connects to an already validated ip:port. The default refuses
	// non-public addresses and pins the dial so a DNS-rebinding response cannot
	// reach a private address.
	DialContext tlsprobe.DialContextFunc
	// RootCAs, when non-nil, replaces the system roots for certificate
	// verification (used by tests and for CA pinning).
	RootCAs *x509.CertPool
	// MaxBodyBytes caps the metadata response size.
	MaxBodyBytes int64
}

func (c Client) defaults() Client {
	if c.Resolver == nil {
		c.Resolver = net.DefaultResolver
	}
	if c.DialContext == nil {
		c.DialContext = publicDialContext
	}
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = DefaultMaxBodyBytes
	}
	return c
}

// publicDialContext dials addr and re-checks the target is a public address on
// the way out, so even a pinned IP that was somehow redirected still fails closed.
func publicDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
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

// Fetch retrieves and parses the SAML metadata at rawURL. It requires HTTPS and
// a validated public hostname, resolves and filters to public addresses, and
// dials each pinned address (so DNS rebinding cannot redirect to a private IP).
func (c Client) Fetch(ctx context.Context, rawURL string, timeout time.Duration) (Metadata, error) {
	c = c.defaults()
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return Metadata{}, ErrInvalidURL
	}
	hostname := u.Hostname()
	if _, err := tlsprobe.NormalizeHostname(hostname); err != nil {
		return Metadata{}, ErrInvalidURL
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}

	addrs, err := c.Resolver.LookupNetIP(ctx, "ip", hostname)
	if err != nil {
		return Metadata{}, ErrDNSFailed
	}
	public := publicAddrs(addrs)
	if len(public) == 0 {
		return Metadata{}, ErrNoPublicAddress
	}

	var lastErr error = ErrInternal
	for _, ip := range public {
		meta, err := c.fetchFrom(ctx, u, hostname, port, ip, timeout)
		if err == nil {
			return meta, nil
		}
		lastErr = err
		if errors.Is(err, context.DeadlineExceeded) {
			break
		}
	}
	return Metadata{}, lastErr
}

func (c Client) fetchFrom(ctx context.Context, u *url.URL, hostname, port string, ip netip.Addr, timeout time.Duration) (Metadata, error) {
	ipctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return c.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		},
		TLSClientConfig: &tls.Config{ServerName: hostname, MinVersion: tls.VersionTLS12, RootCAs: c.RootCAs},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrRedirect
		},
	}

	req, err := http.NewRequestWithContext(ipctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Metadata{}, ErrInvalidURL
	}
	req.Header.Set("Accept", "application/samlmetadata+xml, application/xml, text/xml")

	resp, err := client.Do(req)
	if err != nil {
		return Metadata{}, categorize(err, ipctx)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.MaxBodyBytes+1))
	if err != nil {
		return Metadata{}, ErrHTTPFailed
	}
	if int64(len(body)) > c.MaxBodyBytes {
		return Metadata{}, ErrTooLarge
	}
	if resp.StatusCode != http.StatusOK {
		return Metadata{}, ErrHTTPFailed
	}
	return Parse(body)
}

func publicAddrs(addrs []netip.Addr) []netip.Addr {
	unique := make(map[netip.Addr]struct{}, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if !addr.IsValid() {
			continue
		}
		addr = addr.Unmap()
		if !tlsprobe.IsPublicIP(addr) {
			continue
		}
		if _, ok := unique[addr]; ok {
			continue
		}
		unique[addr] = struct{}{}
		out = append(out, addr)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Is4() != out[j].Is4() {
			return out[i].Is4()
		}
		return out[i].Compare(out[j]) < 0
	})
	return out
}

func categorize(err error, ctx context.Context) error {
	if errors.Is(err, ErrRedirect) {
		return ErrRedirect
	}
	if errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded {
		return ErrTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ErrTimeout
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return ErrTLSFailed
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if _, ok := urlErr.Err.(*net.OpError); ok {
			return ErrDialFailed
		}
	}
	return ErrHTTPFailed
}
