package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

var pushNow = time.Date(2026, 5, 1, 12, 0, 0, 500000000, time.UTC)

func sample(host string, port int) tlsprobe.ProbeResponse {
	return tlsprobe.ProbeResponse{
		Hostname: host, Port: port, ObservedAt: "2026-05-01T12:00:00Z",
		Certs: []tlsprobe.CertMetadata{}, IPs: []tlsprobe.IPProbeResult{},
	}
}

func TestNewPusherRejectsUnsafeURLs(t *testing.T) {
	for _, raw := range []string{
		"http://ingest.example.test/tls",
		"https://",
		"https://user:pass@ingest.example.test/tls",
		"https://ingest.example.test/tls?token=abc",
		"https://ingest.example.test/tls#fragment",
		"https://ingest.example.test:0/tls",
		"https://ingest.example.test:65536/tls",
		"ftp://ingest.example.test/tls",
	} {
		if _, err := NewPusher(raw, "token", PushOptions{}); !errors.Is(err, ErrInvalidURL) {
			t.Errorf("NewPusher(%q) = %v, want ErrInvalidURL", raw, err)
		}
	}
	if _, err := NewPusher("https://ingest.example.test/tls", "", PushOptions{}); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("empty token = %v, want ErrInvalidToken", err)
	}
	if _, err := NewPusher("https://ingest.example.test/tls", strings.Repeat("a", 4097), PushOptions{}); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("oversized token = %v, want ErrInvalidToken", err)
	}
}

func TestNewPusherRejectsUnknownTransport(t *testing.T) {
	client := &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("synthetic")
	})}
	if _, err := NewPusher("https://ingest.example.test/tls", "token", PushOptions{Client: client}); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("NewPusher(custom transport) = %v, want ErrInvalidConfiguration", err)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPushSendsBearerAndDeterministicPayload(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer synthetic-token" {
			t.Errorf("authorization = %q", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("content-type = %q", got)
		}
		if got := r.Header.Get("User-Agent"); !strings.HasPrefix(got, "certtide-agent/") {
			t.Errorf("user-agent = %q", got)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	pusher, err := NewPusher(server.URL+"/api/tls/ingest", "synthetic-token",
		PushOptions{Client: server.Client(), Now: func() time.Time { return pushNow }})
	if err != nil {
		t.Fatalf("NewPusher: %v", err)
	}
	results := []tlsprobe.ProbeResponse{sample("b.internal", 443), sample("a.internal", 8443)}
	if err := pusher.Push(context.Background(), results); err != nil {
		t.Fatalf("Push: %v", err)
	}
	if err := pusher.Push(context.Background(), results); err != nil {
		t.Fatalf("Push (second): %v", err)
	}
	mu.Lock()
	captured := append([]string(nil), bodies...)
	mu.Unlock()
	if len(captured) != 2 {
		t.Fatalf("requests = %d, want 2", len(captured))
	}
	if captured[0] != captured[1] {
		t.Fatal("payload is not deterministic across identical pushes")
	}
	if strings.Contains(captured[0], "PRIVATE KEY") || strings.Contains(captured[0], "BEGIN CERTIFICATE") {
		t.Fatal("payload leaked private key or PEM material")
	}
	var payload struct {
		SchemaVersion int                      `json:"schemaVersion"`
		PushedAt      string                   `json:"pushedAt"`
		Results       []tlsprobe.ProbeResponse `json:"results"`
	}
	if err := json.Unmarshal([]byte(captured[0]), &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.SchemaVersion != SchemaVersion || payload.PushedAt != "2026-05-01T12:00:00Z" {
		t.Fatalf("payload envelope = %+v", payload)
	}
	if len(payload.Results) != 2 || payload.Results[0].Hostname != "a.internal" || payload.Results[1].Hostname != "b.internal" {
		t.Fatalf("results are not sorted by hostname: %+v", payload.Results)
	}
}

func TestPushRefusesRedirects(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer server.Close()

	pusher, err := NewPusher(server.URL, "synthetic-token", PushOptions{Client: server.Client()})
	if err != nil {
		t.Fatalf("NewPusher: %v", err)
	}
	if err := pusher.Push(context.Background(), []tlsprobe.ProbeResponse{sample("a.internal", 443)}); !errors.Is(err, ErrRejected) {
		t.Fatalf("Push(redirect) = %v, want ErrRejected", err)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("requests = %d, want exactly 1 (no redirect follow)", got)
	}
}

func TestPushMapsStatuses(t *testing.T) {
	tests := []struct {
		status int
		want   error
	}{
		{401, ErrUnauthorized},
		{403, ErrForbidden},
		{429, ErrRateLimited},
		{500, ErrServer},
		{503, ErrServer},
		{400, ErrRejected},
		{422, ErrRejected},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte("upstream body that must never be surfaced"))
			}))
			defer server.Close()
			pusher, err := NewPusher(server.URL, "synthetic-token", PushOptions{Client: server.Client()})
			if err != nil {
				t.Fatalf("NewPusher: %v", err)
			}
			err = pusher.Push(context.Background(), []tlsprobe.ProbeResponse{sample("a.internal", 443)})
			if !errors.Is(err, tt.want) {
				t.Fatalf("Push(%d) = %v, want %v", tt.status, err, tt.want)
			}
			if strings.Contains(err.Error(), "upstream body") {
				t.Fatal("error leaked the upstream response body")
			}
		})
	}
}

func TestPushBoundsResponseBodyAndReportsNetworkFailures(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("x", 2*MaxResponseBytes)))
	}))
	defer server.Close()
	pusher, err := NewPusher(server.URL, "synthetic-token", PushOptions{Client: server.Client()})
	if err != nil {
		t.Fatalf("NewPusher: %v", err)
	}
	if err := pusher.Push(context.Background(), []tlsprobe.ProbeResponse{sample("a.internal", 443)}); err != nil {
		t.Fatalf("Push(large response): %v", err)
	}

	closed, err := NewPusher("https://127.0.0.1:1/ingest", "synthetic-token", PushOptions{Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewPusher: %v", err)
	}
	err = closed.Push(context.Background(), []tlsprobe.ProbeResponse{sample("a.internal", 443)})
	if !errors.Is(err, ErrNetwork) {
		t.Fatalf("Push(closed port) = %v, want ErrNetwork", err)
	}
	if strings.Contains(err.Error(), "synthetic-token") {
		t.Fatal("network error leaked the token")
	}
}

func TestPushRejectsEmptyOversizedAndTooManyResults(t *testing.T) {
	pusher, err := NewPusher("https://ingest.example.test/tls", "synthetic-token", PushOptions{})
	if err != nil {
		t.Fatalf("NewPusher: %v", err)
	}
	if err := pusher.Push(context.Background(), nil); !errors.Is(err, ErrNoTargets) {
		t.Fatalf("Push(nil) = %v, want ErrNoTargets", err)
	}
	tooMany := make([]tlsprobe.ProbeResponse, MaxTargets+1)
	for i := range tooMany {
		tooMany[i] = sample("a.internal", 443)
	}
	if err := pusher.Push(context.Background(), tooMany); !errors.Is(err, ErrTooManyTargets) {
		t.Fatalf("Push(too many) = %v, want ErrTooManyTargets", err)
	}
	huge := sample(strings.Repeat("a", MaxRequestBytes), 443)
	if err := pusher.Push(context.Background(), []tlsprobe.ProbeResponse{huge}); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("Push(oversized) = %v, want ErrPayloadTooLarge", err)
	}
}

func TestRetryClassification(t *testing.T) {
	for _, err := range []error{ErrNetwork, ErrRateLimited, ErrServer} {
		if !IsRetryable(err) || IsTerminal(err) {
			t.Errorf("%v: retryable = %v terminal = %v", err, IsRetryable(err), IsTerminal(err))
		}
	}
	for _, err := range []error{ErrUnauthorized, ErrForbidden} {
		if IsRetryable(err) || !IsTerminal(err) {
			t.Errorf("%v: retryable = %v terminal = %v", err, IsRetryable(err), IsTerminal(err))
		}
	}
	for _, err := range []error{ErrRejected, ErrPayloadTooLarge} {
		if IsRetryable(err) || IsTerminal(err) {
			t.Errorf("%v must stop without retry", err)
		}
	}
}
