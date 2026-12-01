package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

const (
	defaultListenPort    = "8080"
	maxProbeBody         = 4096
	maxConcurrentProbes  = 16
	requestDeadlineSlack = 5 * time.Second
	maxRequestDeadline   = 25 * time.Second
)

var errAuthTokenRequired = errors.New("PROBER_AUTH_TOKEN is required")

type config struct {
	port        string
	token       string
	allowNoAuth bool
}

func parseBool(value string) bool {
	return strings.EqualFold(value, "true") || value == "1"
}

func loadConfig(getenv func(string) string) (config, error) {
	cfg := config{
		port:        getenv("PORT"),
		token:       getenv("PROBER_AUTH_TOKEN"),
		allowNoAuth: parseBool(getenv("PROBER_ALLOW_NO_AUTH")),
	}
	if cfg.port == "" {
		cfg.port = defaultListenPort
	}
	if cfg.token == "" && !cfg.allowNoAuth {
		return config{}, errAuthTokenRequired
	}
	return cfg, nil
}

type server struct {
	prober      *tlsprobe.Prober
	token       string
	allowNoAuth bool
	sem         chan struct{}
	deadline    func(time.Duration) time.Duration
}

func newServer(prober *tlsprobe.Prober, token string, allowNoAuth bool) *server {
	return &server{
		prober:      prober,
		token:       token,
		allowNoAuth: allowNoAuth,
		sem:         make(chan struct{}, maxConcurrentProbes),
		deadline:    requestDeadline,
	}
}

func requestDeadline(effectiveTimeout time.Duration) time.Duration {
	deadline := effectiveTimeout + requestDeadlineSlack
	if deadline > maxRequestDeadline {
		return maxRequestDeadline
	}
	return deadline
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/probe", s.handleProbe)
	return mux
}

func main() {
	log.SetFlags(0)

	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		log.Print("prober: PROBER_AUTH_TOKEN is required; refusing to start")
		os.Exit(1)
	}
	if cfg.allowNoAuth {
		log.Print("prober: WARNING: PROBER_ALLOW_NO_AUTH is set; serving without authentication; never use in deployment")
	}

	srv := newServer(tlsprobe.NewProber(tlsprobe.Prober{}), cfg.token, cfg.allowNoAuth)
	httpServer := &http.Server{
		Addr:              ":" + cfg.port,
		Handler:           srv.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("prober: server error: %v", err)
		os.Exit(1)
	}
}

func (s *server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed"))
		return
	}
	if !s.authorized(r) {
		writeJSON(w, http.StatusUnauthorized, errorBody("unauthorized"))
		return
	}

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusServiceUnavailable, errorBody("busy"))
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxProbeBody)
	defer r.Body.Close()

	var raw json.RawMessage
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&raw); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"))
		return
	}

	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"))
		return
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"))
		return
	}

	bodyDec := json.NewDecoder(bytes.NewReader(trimmed))
	bodyDec.DisallowUnknownFields()
	var req tlsprobe.ProbeRequest
	if err := bodyDec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"))
		return
	}

	if _, err := tlsprobe.NormalizeHostname(req.Hostname); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_hostname"))
		return
	}
	port, err := tlsprobe.ValidatePort(req.Port)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_port"))
		return
	}
	if !tlsprobe.IsAllowedProbePort(port) {
		writeJSON(w, http.StatusBadRequest, errorBody("port_not_allowed"))
		return
	}

	var timeout time.Duration
	if req.Timeout != "" {
		timeout, err = time.ParseDuration(req.Timeout)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"))
			return
		}
		if timeout <= 0 {
			writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"))
			return
		}
	}

	effectiveTimeout := timeout
	if effectiveTimeout == 0 {
		effectiveTimeout = s.prober.DefaultTimeout
	}
	if effectiveTimeout > tlsprobe.MaxProbeTimeout {
		effectiveTimeout = tlsprobe.MaxProbeTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.deadline(effectiveTimeout))
	defer cancel()

	resp, err := s.prober.Probe(ctx, req.Hostname, port, timeout)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid_request"))
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) authorized(r *http.Request) bool {
	if s.token == "" {
		return s.allowNoAuth
	}
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	return constantTimeEqual(strings.TrimPrefix(header, prefix), s.token)
}

func constantTimeEqual(got, want string) bool {
	if len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func errorBody(code string) map[string]string {
	return map[string]string{"error": code}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
