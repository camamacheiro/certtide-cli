package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

type agentResolver struct{ addrs []netip.Addr }

func (r agentResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r.addrs, nil
}

func agentProber(targetAddr string) *tlsprobe.Prober {
	return tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: agentResolver{addrs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, targetAddr)
		},
		Now:             func() time.Time { return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC) },
		AllowPrivateIPs: true,
	})
}

func TestAgentCommandOncePushes(t *testing.T) {
	t.Setenv("CERTTIDE_AGENT_TOKEN_TEST", "synthetic-token")
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer target.Close()
	var mu sync.Mutex
	var pushed struct {
		Results []tlsprobe.ProbeResponse `json:"results"`
	}
	ingest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer synthetic-token" {
			t.Errorf("authorization = %q", got)
		}
		var body struct {
			Results []tlsprobe.ProbeResponse `json:"results"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode push: %v", err)
		}
		mu.Lock()
		pushed = body
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ingest.Close()

	var stdout, stderr bytes.Buffer
	code := runAgent([]string{"--url", ingest.URL, "--target", "app.internal", "--once",
		"--token-env", "CERTTIDE_AGENT_TOKEN_TEST"}, &stdout, &stderr,
		agentDeps{Prober: agentProber(target.Listener.Addr().String()), Client: ingest.Client()})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr %q)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "pushed 1 endpoint") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	mu.Lock()
	results := pushed.Results
	mu.Unlock()
	if len(results) != 1 || results[0].Hostname != "app.internal" || len(results[0].Certs) == 0 {
		t.Fatalf("pushed results = %+v", results)
	}
}

func TestAgentCommandRejectsUnsafeConfiguration(t *testing.T) {
	t.Setenv("CERTTIDE_AGENT_TOKEN_TEST", "synthetic-token")
	tests := []struct {
		name string
		args []string
	}{
		{"missing url", []string{"--target", "app.internal", "--token-env", "CERTTIDE_AGENT_TOKEN_TEST"}},
		{"missing target", []string{"--url", "https://ingest.example.test/tls", "--token-env", "CERTTIDE_AGENT_TOKEN_TEST"}},
		{"raw token flag", []string{"--url", "https://ingest.example.test/tls", "--target", "app.internal", "--token", "secret"}},
		{"http url", []string{"--url", "http://ingest.example.test/tls", "--target", "app.internal", "--token-env", "CERTTIDE_AGENT_TOKEN_TEST"}},
		{"zero interval", []string{"--url", "https://ingest.example.test/tls", "--target", "app.internal", "--interval", "0s", "--token-env", "CERTTIDE_AGENT_TOKEN_TEST"}},
		{"zero timeout", []string{"--url", "https://ingest.example.test/tls", "--target", "app.internal", "--once", "--timeout", "0s", "--token-env", "CERTTIDE_AGENT_TOKEN_TEST"}},
		{"positional argument", []string{"--url", "https://ingest.example.test/tls", "--target", "app.internal", "--once", "extra", "--token-env", "CERTTIDE_AGENT_TOKEN_TEST"}},
		{"missing token", []string{"--url", "https://ingest.example.test/tls", "--target", "app.internal", "--once", "--token-env", "CERTTIDE_AGENT_TOKEN_UNSET"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := runAgent(tt.args, &stdout, &stderr, agentDeps{}); code != 2 {
				t.Fatalf("exit code = %d, want 2", code)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdout.String())
			}
			if stderr.Len() == 0 {
				t.Fatal("stderr is empty, want a short reason")
			}
		})
	}
}

func TestAgentCommandRejectsWorldReadableTokenFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	path := t.TempDir() + "/token"
	if err := os.WriteFile(path, []byte("synthetic-token"), 0o644); err != nil {
		t.Fatalf("write token: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod token: %v", err)
	}
	var stdout, stderr bytes.Buffer
	code := runAgent([]string{"--url", "https://ingest.example.test/tls", "--target", "app.internal",
		"--once", "--token-file", path}, &stdout, &stderr, agentDeps{})
	if code != 2 || !strings.Contains(stderr.String(), "group or world") {
		t.Fatalf("exit = %d stderr = %q, want the insecure-file rejection", code, stderr.String())
	}
}
