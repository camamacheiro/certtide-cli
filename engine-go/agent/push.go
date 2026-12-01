package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/internal/version"
	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

const (
	// SchemaVersion is the ingest payload schema the SaaS accepts.
	SchemaVersion = 1
	// MaxRequestBytes bounds the marshalled push body.
	MaxRequestBytes = 1 << 20
	// MaxResponseBytes bounds how much of an ingest response is read.
	MaxResponseBytes = 64 << 10
	// DefaultPushTimeout bounds one push request.
	DefaultPushTimeout = 30 * time.Second
)

var (
	ErrInvalidConfiguration = errors.New("invalid agent configuration")
	ErrInvalidURL           = errors.New("ingest url must be https with a host, no credentials, query or fragment")
	ErrInvalidToken         = errors.New("invalid agent token")
	ErrPayloadTooLarge      = errors.New("push payload too large")
	ErrUnauthorized         = errors.New("agent token rejected")
	ErrForbidden            = errors.New("agent not permitted")
	ErrRateLimited          = errors.New("ingest rate limited")
	ErrServer               = errors.New("ingest server error")
	ErrRejected             = errors.New("ingest rejected the push")
	ErrNetwork              = errors.New("ingest network error")
)

// PushOptions injects the clock, HTTP client and timeout. Production uses the
// zero value; tests inject an httptest TLS client and a fixed clock.
type PushOptions struct {
	Client  *http.Client
	Now     func() time.Time
	Timeout time.Duration
}

// Pusher posts one bounded, deterministic payload to the HTTPS ingest URL. It
// never logs or returns the token or an upstream response body.
type Pusher struct {
	url    string
	token  string
	client *http.Client
	now    func() time.Time
}

// NewPusher validates the ingest URL and enforces HTTPS, TLS 1.2+ and refused
// redirects. A non-nil client is copied, never mutated.
func NewPusher(rawURL, token string, options PushOptions) (*Pusher, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" {
		return nil, ErrInvalidURL
	}
	if port := parsed.Port(); port != "" {
		parsedPort, err := strconv.Atoi(port)
		if err != nil || parsedPort < 1 || parsedPort > 65535 {
			return nil, ErrInvalidURL
		}
	}
	if token == "" || len(token) > 4096 {
		return nil, ErrInvalidToken
	}

	timeout := options.Timeout
	if timeout <= 0 {
		timeout = DefaultPushTimeout
	}
	client := options.Client
	if client == nil {
		client = &http.Client{}
	}
	var transport *http.Transport
	switch current := client.Transport.(type) {
	case nil:
		base, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return nil, ErrInvalidConfiguration
		}
		transport = base.Clone()
	case *http.Transport:
		transport = current.Clone()
	default:
		return nil, ErrInvalidConfiguration
	}
	tlsConfig := transport.TLSClientConfig
	if tlsConfig == nil {
		tlsConfig = &tls.Config{}
	} else {
		tlsConfig = tlsConfig.Clone()
	}
	if tlsConfig.MinVersion < tls.VersionTLS12 {
		tlsConfig.MinVersion = tls.VersionTLS12
	}
	transport.TLSClientConfig = tlsConfig

	hardened := *client
	hardened.Transport = transport
	hardened.Timeout = timeout
	hardened.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	now := options.Now
	if now == nil {
		now = time.Now
	}
	return &Pusher{url: rawURL, token: token, client: &hardened, now: now}, nil
}

type pushPayload struct {
	SchemaVersion int                      `json:"schemaVersion"`
	PushedAt      string                   `json:"pushedAt"`
	Results       []tlsprobe.ProbeResponse `json:"results"`
}

// Push sends the sweep results. The results are sorted by hostname then port so
// the body is deterministic, and only public certificate metadata is included.
func (p *Pusher) Push(ctx context.Context, results []tlsprobe.ProbeResponse) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(results) == 0 {
		return ErrNoTargets
	}
	if len(results) > MaxTargets {
		return ErrTooManyTargets
	}
	sorted := append([]tlsprobe.ProbeResponse(nil), results...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Hostname != sorted[j].Hostname {
			return sorted[i].Hostname < sorted[j].Hostname
		}
		return sorted[i].Port < sorted[j].Port
	})
	body, err := json.Marshal(pushPayload{
		SchemaVersion: SchemaVersion,
		PushedAt:      p.now().UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z"),
		Results:       sorted,
	})
	if err != nil {
		return ErrRejected
	}
	if len(body) > MaxRequestBytes {
		return ErrPayloadTooLarge
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(body))
	if err != nil {
		return ErrInvalidURL
	}
	request.Header.Set("Authorization", "Bearer "+p.token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "certtide-agent/"+version.String())

	response, err := p.client.Do(request)
	if err != nil {
		return ErrNetwork
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, MaxResponseBytes))

	switch {
	case response.StatusCode >= 200 && response.StatusCode < 300:
		return nil
	case response.StatusCode == http.StatusUnauthorized:
		return ErrUnauthorized
	case response.StatusCode == http.StatusForbidden:
		return ErrForbidden
	case response.StatusCode == http.StatusTooManyRequests:
		return ErrRateLimited
	case response.StatusCode >= 500:
		return ErrServer
	default:
		return ErrRejected
	}
}

// IsRetryable reports whether a push failure may be retried with backoff.
func IsRetryable(err error) bool {
	return errors.Is(err, ErrNetwork) || errors.Is(err, ErrRateLimited) || errors.Is(err, ErrServer)
}

// IsTerminal reports a revoked or missing agent key, which must stop the loop.
func IsTerminal(err error) bool {
	return errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrForbidden)
}
