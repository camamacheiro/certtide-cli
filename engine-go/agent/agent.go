// Package agent implements the on-prem probe agent: it probes internal
// hostnames over outbound HTTPS only, then pushes public certificate metadata
// to the SaaS ingest endpoint. It never listens on a port and never handles
// private keys or raw certificate bytes.
package agent

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

// MaxTargets bounds one sweep and one push, matching the SaaS per-organization
// endpoint cap.
const MaxTargets = 200

// DefaultInterval is the delay between sweeps when --interval is not set.
const DefaultInterval = 15 * time.Minute

// DefaultTimeout is the per-target probe timeout.
const DefaultTimeout = 10 * time.Second

// DefaultBackoff is the first retry delay after a retryable push failure.
const DefaultBackoff = time.Second

// MaxBackoff caps the exponential retry delay.
const MaxBackoff = time.Minute

var (
	ErrNoTargets       = errors.New("no targets configured")
	ErrTooManyTargets  = errors.New("too many targets (maximum 200)")
	ErrInvalidTarget   = errors.New("invalid target")
	ErrInvalidInterval = errors.New("interval must be greater than 0")
)

// Target is one hostname and TCP port to probe.
type Target struct {
	Hostname string
	Port     int
}

func (t Target) String() string {
	return net.JoinHostPort(t.Hostname, strconv.Itoa(t.Port))
}

// ParseTarget accepts "hostname" (port 443), "hostname:port" or
// "[ipv6]:port". Hostnames use the internal-DNS variant: single-label and
// reserved-suffix names are allowed, IP literals and ports embedded in the
// hostname are not. An explicit port must be 1..65535.
func ParseTarget(raw string) (Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Target{}, ErrInvalidTarget
	}

	host, port := raw, 443
	if strings.HasPrefix(raw, "[") || strings.Count(raw, ":") == 1 {
		parsedHost, parsedPort, err := net.SplitHostPort(raw)
		if err != nil {
			return Target{}, ErrInvalidTarget
		}
		host = parsedHost
		port, err = strconv.Atoi(parsedPort)
		if err != nil || port < 1 || port > 65535 {
			return Target{}, ErrInvalidTarget
		}
	}

	name, err := tlsprobe.NormalizeInternalHostname(host)
	if err != nil {
		return Target{}, ErrInvalidTarget
	}
	return Target{Hostname: name, Port: port}, nil
}

// ParseTargets validates, de-duplicates and sorts a target list.
func ParseTargets(raw []string) ([]Target, error) {
	if len(raw) == 0 {
		return nil, ErrNoTargets
	}
	if len(raw) > MaxTargets {
		return nil, ErrTooManyTargets
	}
	seen := make(map[string]struct{}, len(raw))
	targets := make([]Target, 0, len(raw))
	for _, value := range raw {
		target, err := ParseTarget(value)
		if err != nil {
			return nil, fmt.Errorf("%w: %q", ErrInvalidTarget, value)
		}
		key := target.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		targets = append(targets, target)
	}
	sortTargets(targets)
	return targets, nil
}

func sortTargets(targets []Target) {
	for i := 1; i < len(targets); i++ {
		for j := i; j > 0; j-- {
			a, b := targets[j-1], targets[j]
			if a.Hostname < b.Hostname || (a.Hostname == b.Hostname && a.Port <= b.Port) {
				break
			}
			targets[j-1], targets[j] = b, a
		}
	}
}

// Agent probes the configured targets with the on-prem policy and pushes one
// payload per sweep.
type Agent struct {
	Prober   *tlsprobe.Prober
	Pusher   *Pusher
	Targets  []Target
	Timeout  time.Duration
	Backoff  time.Duration
	Jitter   func() float64
	Now      func() time.Time
	Interval time.Duration
}

func (a *Agent) timeout() time.Duration {
	if a.Timeout <= 0 {
		return DefaultTimeout
	}
	return a.Timeout
}

// Sweep probes every target once, in target order, and returns the public
// metadata responses. It stops on cancellation and never publishes a partial
// sweep.
func (a *Agent) Sweep(ctx context.Context) ([]tlsprobe.ProbeResponse, error) {
	if a.Prober == nil || a.Pusher == nil {
		return nil, ErrInvalidConfiguration
	}
	results := make([]tlsprobe.ProbeResponse, 0, len(a.Targets))
	for _, target := range a.Targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, err := a.Prober.Probe(ctx, target.Hostname, target.Port, a.timeout())
		if err != nil {
			return nil, err
		}
		results = append(results, resp)
	}
	return results, nil
}

// RunOnce performs one sweep and one push.
func (a *Agent) RunOnce(ctx context.Context) error {
	results, err := a.Sweep(ctx)
	if err != nil {
		return err
	}
	return a.Pusher.Push(ctx, results)
}

// Run sweeps and pushes repeatedly until the context is cancelled. A
// retryable push failure (network, 429 or 5xx) is retried with jittered
// exponential backoff; 401/403 stops at once because the agent key is missing,
// revoked or not permitted; any other rejection stops as well.
func (a *Agent) Run(ctx context.Context) error {
	interval := a.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	backoff := a.Backoff
	if backoff <= 0 {
		backoff = DefaultBackoff
	}
	jitter := a.Jitter
	if jitter == nil {
		jitter = rand.Float64
	}

	for {
		err := a.RunOnce(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err == nil {
			backoff = a.Backoff
			if backoff <= 0 {
				backoff = DefaultBackoff
			}
			if !sleep(ctx, interval) {
				return nil
			}
			continue
		}
		if IsTerminal(err) || !IsRetryable(err) {
			return err
		}
		delay := backoffWithJitter(backoff, jitter())
		if !sleep(ctx, delay) {
			return nil
		}
		if backoff < MaxBackoff {
			backoff *= 2
			if backoff > MaxBackoff {
				backoff = MaxBackoff
			}
		}
	}
}

// backoffWithJitter applies up to +25% jitter so a fleet of agents does not
// retry in lockstep.
func backoffWithJitter(base time.Duration, fraction float64) time.Duration {
	if fraction != fraction {
		fraction = 0
	}
	if fraction < 0 {
		fraction = 0
	}
	if fraction > 1 {
		fraction = 1
	}
	return base + time.Duration(float64(base)*0.25*fraction)
}

func sleep(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
