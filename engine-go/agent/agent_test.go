package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

type staticResolver struct{ addrs []netip.Addr }

func (r staticResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r.addrs, nil
}

func fixedNow() time.Time { return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC) }

func privateProber(targetAddr string) *tlsprobe.Prober {
	return tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: staticResolver{addrs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, targetAddr)
		},
		Now:             fixedNow,
		AllowPrivateIPs: true,
	})
}

func TestParseTargets(t *testing.T) {
	targets, err := ParseTargets([]string{"b.internal:8443", "a.internal", "a.internal", "a.internal:443"})
	if err != nil {
		t.Fatalf("ParseTargets: %v", err)
	}
	if len(targets) != 2 || targets[0] != (Target{Hostname: "a.internal", Port: 443}) ||
		targets[1] != (Target{Hostname: "b.internal", Port: 8443}) {
		t.Fatalf("targets = %+v, want de-duplicated and sorted", targets)
	}
	if got := targets[0].String(); got != "a.internal:443" {
		t.Fatalf("Target.String() = %q", got)
	}
}

func TestParseTargetsRejectsInvalidAndOversized(t *testing.T) {
	for _, raw := range []string{"", " ", "10.0.0.1", "host:0", "host:70000", "host:abc", "bad host", "*.internal", "host..internal"} {
		if _, err := ParseTargets([]string{raw}); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("ParseTargets(%q) = %v, want ErrInvalidTarget", raw, err)
		}
	}
	if _, err := ParseTargets(nil); !errors.Is(err, ErrNoTargets) {
		t.Fatalf("ParseTargets(nil) = %v, want ErrNoTargets", err)
	}
	many := make([]string, MaxTargets+1)
	for i := range many {
		many[i] = "h" + string(rune('a'+i%26)) + ".internal"
	}
	if _, err := ParseTargets(many); !errors.Is(err, ErrTooManyTargets) {
		t.Fatalf("ParseTargets(%d) = %v, want ErrTooManyTargets", len(many), err)
	}
}

func TestRunOnceProbesInternalHostAndPushes(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer target.Close()

	type pushedPayload struct {
		SchemaVersion int                      `json:"schemaVersion"`
		Results       []tlsprobe.ProbeResponse `json:"results"`
	}
	received := make(chan pushedPayload, 1)
	ingest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body pushedPayload
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode push: %v", err)
		}
		received <- body
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ingest.Close()

	pusher, err := NewPusher(ingest.URL, "synthetic-token", PushOptions{Client: ingest.Client(), Now: fixedNow})
	if err != nil {
		t.Fatalf("NewPusher: %v", err)
	}
	runner := &Agent{
		Prober:  privateProber(target.Listener.Addr().String()),
		Pusher:  pusher,
		Targets: []Target{{Hostname: "app.internal", Port: 443}},
		Timeout: 2 * time.Second,
	}
	if err := runner.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	pushed := <-received
	if pushed.SchemaVersion != SchemaVersion || len(pushed.Results) != 1 {
		t.Fatalf("pushed = %+v", pushed)
	}
	result := pushed.Results[0]
	if result.Hostname != "app.internal" || result.Port != 443 || len(result.Certs) == 0 {
		t.Fatalf("pushed result = %+v, want the internal host certificate metadata", result)
	}
	if result.IPs[0].IP != "10.0.0.5" || !result.IPs[0].Dialed || result.IPs[0].Error != "" {
		t.Fatalf("pushed ip = %+v, want a dialled RFC1918 address", result.IPs[0])
	}
}

func TestRunStopsImmediatelyOnRevokedKey(t *testing.T) {
	var attempts int32
	ingest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer ingest.Close()
	pusher, err := NewPusher(ingest.URL, "synthetic-token", PushOptions{Client: ingest.Client()})
	if err != nil {
		t.Fatalf("NewPusher: %v", err)
	}
	runner := &Agent{Pusher: pusher, Targets: []Target{{Hostname: "app.internal", Port: 443}}, Backoff: time.Millisecond}
	var proberCalls int32
	runner.Prober = tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: staticResolver{addrs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			atomic.AddInt32(&proberCalls, 1)
			return nil, errors.New("synthetic dial failure")
		},
		Now:             fixedNow,
		AllowPrivateIPs: true,
	})
	err = runner.Run(context.Background())
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Run = %v, want ErrUnauthorized", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 1 {
		t.Fatalf("push attempts = %d, want 1", got)
	}
	if got := atomic.LoadInt32(&proberCalls); got != 1 {
		t.Fatalf("sweeps = %d, want 1", got)
	}
}

func TestRunRetriesRateLimitAndServerErrorThenStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var attempts int32
	ingest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch atomic.AddInt32(&attempts, 1) {
		case 1:
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusAccepted)
			cancel()
		}
	}))
	defer ingest.Close()
	pusher, err := NewPusher(ingest.URL, "synthetic-token", PushOptions{Client: ingest.Client()})
	if err != nil {
		t.Fatalf("NewPusher: %v", err)
	}
	runner := &Agent{
		Prober: tlsprobe.NewProber(tlsprobe.Prober{
			Resolver:        staticResolver{addrs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}},
			DialContext:     func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("synthetic") },
			Now:             fixedNow,
			AllowPrivateIPs: true,
		}),
		Pusher:  pusher,
		Targets: []Target{{Hostname: "app.internal", Port: 443}},
		Backoff: time.Millisecond,
		Jitter:  func() float64 { return 0 },
	}
	if err := runner.Run(ctx); err != nil {
		t.Fatalf("Run = %v, want nil after cancellation", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 3 {
		t.Fatalf("push attempts = %d, want 3", got)
	}
}

func TestRunStopsOnPermanentRejection(t *testing.T) {
	var attempts int32
	ingest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer ingest.Close()
	pusher, err := NewPusher(ingest.URL, "synthetic-token", PushOptions{Client: ingest.Client()})
	if err != nil {
		t.Fatalf("NewPusher: %v", err)
	}
	runner := &Agent{
		Prober: tlsprobe.NewProber(tlsprobe.Prober{
			Resolver:        staticResolver{addrs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}},
			DialContext:     func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("synthetic") },
			Now:             fixedNow,
			AllowPrivateIPs: true,
		}),
		Pusher:  pusher,
		Targets: []Target{{Hostname: "app.internal", Port: 443}},
		Backoff: time.Millisecond,
	}
	if err := runner.Run(context.Background()); !errors.Is(err, ErrRejected) {
		t.Fatalf("Run = %v, want ErrRejected", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 1 {
		t.Fatalf("push attempts = %d, want 1 (no retry on 400)", got)
	}
}
