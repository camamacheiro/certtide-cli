package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/camamacheiro/certtide-cli/engine-go/agent"
	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

// agentDeps injects the prober and HTTP client for tests. Production passes the
// zero value, which uses the internal network policy and default transport.
type agentDeps struct {
	Prober *tlsprobe.Prober
	Client *http.Client
}

type targetFlags []string

func (t *targetFlags) String() string { return strings.Join(*t, ",") }

func (t *targetFlags) Set(value string) error {
	*t = append(*t, value)
	return nil
}

func runAgent(args []string, stdout, stderr io.Writer, deps agentDeps) int {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ingestURL := fs.String("url", "", "HTTPS ingest URL")
	tokenEnv := fs.String("token-env", agent.DefaultTokenEnv, "environment variable holding the bearer token")
	tokenFile := fs.String("token-file", "", "file holding the bearer token (must be 0600 on Unix)")
	once := fs.Bool("once", false, "run one sweep and push, then exit")
	interval := fs.Duration("interval", agent.DefaultInterval, "delay between sweeps")
	timeout := fs.Duration("timeout", agent.DefaultTimeout, "per-target probe timeout")
	pushTimeout := fs.Duration("push-timeout", agent.DefaultPushTimeout, "push request timeout")
	var targets targetFlags
	fs.Var(&targets, "target", "target hostname or hostname:port (repeatable, max 200)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: certtide agent --url <https://...> --target <host[:port]> [--once] [--interval 15m]")
		return 2
	}
	if *ingestURL == "" {
		fmt.Fprintln(stderr, "certtide agent: --url is required")
		return 2
	}
	if *timeout <= 0 || *pushTimeout <= 0 {
		fmt.Fprintln(stderr, "certtide agent: timeouts must be greater than 0")
		return 2
	}
	if !*once && *interval <= 0 {
		fmt.Fprintln(stderr, "certtide agent: interval must be greater than 0")
		return 2
	}
	parsed, err := agent.ParseTargets(targets)
	if err != nil {
		fmt.Fprintf(stderr, "certtide agent: %v\n", err)
		return 2
	}
	token, err := agent.LoadToken(*tokenFile, *tokenEnv)
	if err != nil {
		fmt.Fprintf(stderr, "certtide agent: %v\n", err)
		return 2
	}
	pusher, err := agent.NewPusher(*ingestURL, token, agent.PushOptions{Client: deps.Client, Timeout: *pushTimeout})
	if err != nil {
		fmt.Fprintf(stderr, "certtide agent: %v\n", err)
		return 2
	}
	prober := deps.Prober
	if prober == nil {
		// The agent is the only caller that opts into RFC 1918/RFC 4193 probing.
		// Loopback, link-local/metadata and other special-use ranges stay blocked.
		prober = tlsprobe.NewProber(tlsprobe.Prober{AllowPrivateIPs: true})
	}
	runner := &agent.Agent{
		Prober: prober, Pusher: pusher, Targets: parsed, Timeout: *timeout, Interval: *interval,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *once {
		if err := runner.RunOnce(ctx); err != nil {
			fmt.Fprintf(stderr, "certtide agent: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "pushed %d endpoint%s\n", len(parsed), plural(len(parsed)))
		return 0
	}

	fmt.Fprintf(stderr, "certtide agent: pushing %d endpoint%s every %s; stop with Ctrl-C\n",
		len(parsed), plural(len(parsed)), *interval)
	if err := runner.Run(ctx); err != nil {
		fmt.Fprintf(stderr, "certtide agent: %v\n", err)
		return 1
	}
	return 0
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
