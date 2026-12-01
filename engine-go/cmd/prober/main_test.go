package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

type staticResolver struct {
	addrs []netip.Addr
	err   error
}

func (r staticResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return r.addrs, r.err
}

func testServer(t *testing.T, prober *tlsprobe.Prober, token string, allowNoAuth bool) *server {
	t.Helper()
	if prober == nil {
		prober = tlsprobe.NewProber(tlsprobe.Prober{})
	}
	return newServer(prober, token, allowNoAuth)
}

func testHandler(t *testing.T, prober *tlsprobe.Prober, token string) http.Handler {
	t.Helper()
	return testServer(t, prober, token, true).routes()
}

type deadlineResolver struct {
	deadline time.Time
	ok       bool
}

func (r *deadlineResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.deadline, r.ok = ctx.Deadline()
	return nil, nil
}

func serve(h http.Handler, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body: %v (%q)", err, rec.Body.String())
	}
	return body.Error
}

func TestHealthz(t *testing.T) {
	h := testHandler(t, nil, "")
	rec := serve(h, http.MethodGet, "/healthz", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	var body map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode health body: %v", err)
	}
	if !body["ok"] {
		t.Fatalf("health body = %v, want ok true", body)
	}
}

func TestMethodAndPathHandling(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		want   int
	}{
		{"healthz post", http.MethodPost, "/healthz", http.StatusMethodNotAllowed},
		{"probe get", http.MethodGet, "/probe", http.StatusMethodNotAllowed},
		{"probe delete", http.MethodDelete, "/probe", http.StatusMethodNotAllowed},
		{"unknown path", http.MethodGet, "/nope", http.StatusNotFound},
	}
	h := testHandler(t, nil, "")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := serve(h, tt.method, tt.path, "", nil)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestProbeAuth(t *testing.T) {
	const token = "synthetic-test-token"
	validBody := `{"hostname":"app.example.com","port":443}`

	tests := []struct {
		name       string
		token      string
		authHeader string
		wantStatus int
		wantError  string
	}{
		{"missing header", token, "", http.StatusUnauthorized, "unauthorized"},
		{"wrong scheme", token, "Basic " + token, http.StatusUnauthorized, "unauthorized"},
		{"wrong token", token, "Bearer wrong-token", http.StatusUnauthorized, "unauthorized"},
		{"different length", token, "Bearer " + token + "-extra", http.StatusUnauthorized, "unauthorized"},
		{"correct token", token, "Bearer " + token, http.StatusOK, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prober := tlsprobe.NewProber(tlsprobe.Prober{Resolver: staticResolver{}})
			h := testHandler(t, prober, tt.token)
			var headers map[string]string
			if tt.authHeader != "" {
				headers = map[string]string{"Authorization": tt.authHeader}
			}
			rec := serve(h, http.MethodPost, "/probe", validBody, headers)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			if tt.wantError != "" {
				if got := decodeErrorCode(t, rec); got != tt.wantError {
					t.Fatalf("error = %q, want %q", got, tt.wantError)
				}
			}
		})
	}
}

func TestProbeAuthOptOut(t *testing.T) {
	prober := tlsprobe.NewProber(tlsprobe.Prober{Resolver: staticResolver{}})
	code := func(allow bool, header string) int {
		return serve(testServer(t, prober, "", allow).routes(), http.MethodPost, "/probe", `{"hostname":"app.example.com","port":443}`, map[string]string{"Authorization": header}).Code
	}
	if code(false, "") != http.StatusUnauthorized {
		t.Fatal("empty token without opt-out must fail")
	}
	for _, header := range []string{"", "Bearer anything"} {
		if code(true, header) != http.StatusOK {
			t.Fatalf("opt-out header %q", header)
		}
	}
}

func TestProbeRejectsBadRequests(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		wantError string
	}{
		{"unknown field", `{"hostname":"app.example.com","port":443,"bogus":true}`, "invalid_request"},
		{"array", `[]`, "invalid_request"},
		{"null", `null`, "invalid_request"},
		{"string", `"app.example.com"`, "invalid_request"},
		{"number", `123`, "invalid_request"},
		{"empty body", ``, "invalid_request"},
		{"trailing object", `{"hostname":"app.example.com","port":443}{"hostname":"other.example.com"}`, "invalid_request"},
		{"trailing junk", `{"hostname":"app.example.com","port":443} trailing`, "invalid_request"},
		{"invalid hostname", `{"hostname":"127.0.0.1","port":443}`, "invalid_hostname"},
		{"invalid hostname underscore", `{"hostname":"under_score.example.com","port":443}`, "invalid_hostname"},
		{"invalid port high", `{"hostname":"app.example.com","port":70000}`, "invalid_port"},
		{"invalid port negative", `{"hostname":"app.example.com","port":-1}`, "invalid_port"},
		{"invalid timeout", `{"hostname":"app.example.com","timeout":"soon"}`, "invalid_request"},
		{"zero timeout", `{"hostname":"app.example.com","port":443,"timeout":"0s"}`, "invalid_request"},
		{"negative timeout", `{"hostname":"app.example.com","port":443,"timeout":"-5s"}`, "invalid_request"},
	}

	h := testHandler(t, tlsprobe.NewProber(tlsprobe.Prober{Resolver: staticResolver{}}), "")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := serve(h, http.MethodPost, "/probe", tt.body, nil)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (%s)", rec.Code, rec.Body.String())
			}
			if got := decodeErrorCode(t, rec); got != tt.wantError {
				t.Fatalf("error = %q, want %q", got, tt.wantError)
			}
		})
	}
}

func TestProbePortAllowList(t *testing.T) {
	h := testHandler(t, tlsprobe.NewProber(tlsprobe.Prober{Resolver: staticResolver{}}), "")
	for _, port := range []int{443, 8443} {
		if rec := serve(h, http.MethodPost, "/probe", fmt.Sprintf(`{"hostname":"app.example.com","port":%d}`, port), nil); rec.Code != http.StatusOK {
			t.Fatalf("port %d = %d (%s)", port, rec.Code, rec.Body.String())
		}
	}
	for _, port := range []int{8080, 22, 25} {
		if rec := serve(h, http.MethodPost, "/probe", fmt.Sprintf(`{"hostname":"app.example.com","port":%d}`, port), nil); rec.Code != http.StatusBadRequest || decodeErrorCode(t, rec) != "port_not_allowed" {
			t.Fatalf("port %d = %d (%s)", port, rec.Code, rec.Body.String())
		}
	}
}

func TestProbeBusy(t *testing.T) {
	srv := testServer(t, tlsprobe.NewProber(tlsprobe.Prober{Resolver: staticResolver{}}), "", true)
	srv.sem = make(chan struct{}, 1)
	srv.sem <- struct{}{}
	rec := serve(srv.routes(), http.MethodPost, "/probe", `{"hostname":"app.example.com","port":443}`, nil)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" || decodeErrorCode(t, rec) != "busy" {
		t.Fatalf("busy response = %d/%q (%s)", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
}

func TestProbeRequestDeadline(t *testing.T) {
	for _, tt := range []struct {
		override func(time.Duration) time.Duration
		max      time.Duration
	}{{nil, maxRequestDeadline}, {func(time.Duration) time.Duration { return 2 * time.Second }, 2 * time.Second}} {
		resolver := &deadlineResolver{}
		srv := testServer(t, tlsprobe.NewProber(tlsprobe.Prober{Resolver: resolver}), "", true)
		srv.deadline = tt.override
		if srv.deadline == nil {
			srv.deadline = requestDeadline
		}
		rec := serve(srv.routes(), http.MethodPost, "/probe", `{"hostname":"app.example.com","port":443,"timeout":"1h"}`, nil)
		if rec.Code != http.StatusOK || !resolver.ok {
			t.Fatalf("status %d, deadline %v (%s)", rec.Code, resolver.ok, rec.Body.String())
		}
		if remaining := time.Until(resolver.deadline); remaining <= 0 || remaining > tt.max {
			t.Fatalf("remaining deadline = %v, want (0, %v]", remaining, tt.max)
		}
	}
}

func TestProbeRejectsOversizedBody(t *testing.T) {
	body := `{"hostname":"app.example.com","padding":"` + strings.Repeat("a", 5000) + `"}`
	h := testHandler(t, tlsprobe.NewProber(tlsprobe.Prober{Resolver: staticResolver{}}), "")
	rec := serve(h, http.MethodPost, "/probe", body, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if got := decodeErrorCode(t, rec); got != "invalid_request" {
		t.Fatalf("error = %q, want invalid_request", got)
	}
}

func TestProbeSuccess(t *testing.T) {
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsServer.Close()
	target := tlsServer.Listener.Addr().String()

	fixed := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	prober := tlsprobe.NewProber(tlsprobe.Prober{
		Resolver: staticResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "1.1.1.1:443" {
				return nil, fmt.Errorf("unexpected dial address %q", addr)
			}
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, target)
		},
		Now: func() time.Time { return fixed },
	})

	h := testHandler(t, prober, "")
	rec := serve(h, http.MethodPost, "/probe", `{"hostname":"app.example.com","port":443,"timeout":"5s"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}

	var resp tlsprobe.ProbeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode probe response: %v", err)
	}
	if resp.Hostname != "app.example.com" || resp.Port != 443 {
		t.Fatalf("identity = %q/%d", resp.Hostname, resp.Port)
	}
	if len(resp.IPs) != 1 || resp.IPs[0].IP != "1.1.1.1" {
		t.Fatalf("IPs = %+v", resp.IPs)
	}
	if !resp.IPs[0].Dialed {
		t.Fatal("public IP should be dialled")
	}
	if len(resp.IPs[0].CertID) != 64 {
		t.Fatalf("cert id length = %d, want 64", len(resp.IPs[0].CertID))
	}
	if len(resp.Certs) == 0 {
		t.Fatal("response should include certificate metadata")
	}
	if resp.ObservedAt != "2026-05-01T12:00:00Z" {
		t.Fatalf("observedAt = %q", resp.ObservedAt)
	}
}

func TestLoadConfig(t *testing.T) {
	tests := []struct {
		name       string
		env        map[string]string
		wantPort   string
		wantToken  string
		wantNoAuth bool
		wantErr    bool
	}{
		{"no token", map[string]string{}, "", "", false, true},
		{"port no token", map[string]string{"PORT": "9090"}, "", "", false, true},
		{"token", map[string]string{"PROBER_AUTH_TOKEN": "synthetic-token"}, "8080", "synthetic-token", false, false},
		{"opt-out", map[string]string{"PROBER_ALLOW_NO_AUTH": "true"}, "8080", "", true, false},
		{"opt-out uppercase", map[string]string{"PROBER_ALLOW_NO_AUTH": "TRUE"}, "8080", "", true, false},
		{"opt-out one", map[string]string{"PROBER_ALLOW_NO_AUTH": "1"}, "8080", "", true, false},
		{"opt-out with token", map[string]string{"PROBER_ALLOW_NO_AUTH": "true", "PROBER_AUTH_TOKEN": "synthetic-token"}, "8080", "synthetic-token", true, false},
		{"non-true value", map[string]string{"PROBER_ALLOW_NO_AUTH": "yes"}, "", "", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := loadConfig(func(key string) string { return tt.env[key] })
			if tt.wantErr {
				if err == nil {
					t.Fatal("loadConfig should fail without a token when opt-out is not set")
				}
				return
			}
			if err != nil {
				t.Fatalf("loadConfig error: %v", err)
			}
			if cfg.port != tt.wantPort || cfg.token != tt.wantToken || cfg.allowNoAuth != tt.wantNoAuth {
				t.Fatalf("config = %+v, want port=%q token=%q allowNoAuth=%v", cfg, tt.wantPort, tt.wantToken, tt.wantNoAuth)
			}
		})
	}
}

func TestLoadConfigRequiresToken(t *testing.T) {
	if _, err := loadConfig(func(string) string { return "" }); !errors.Is(err, errAuthTokenRequired) {
		t.Fatalf("loadConfig error = %v, want errAuthTokenRequired", err)
	}
}
