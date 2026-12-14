package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/assess"
	"github.com/camamacheiro/certtide-cli/engine-go/internal/version"
	"github.com/camamacheiro/certtide-cli/engine-go/saml"
	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

const usage = "usage: certtide [version|probe <hostname> [--port 443] [--timeout 10s] [--renewal]|audit [hosts...] [--file hosts.txt] [--format table|json] [--fail-on warning|critical|all|none]|saml <metadata-url> [--timeout 10s]|agent --url <https://...> --target <host[:port]> [--once]|pse]"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil, nil))
}

func run(args []string, stdout, stderr io.Writer, prober *tlsprobe.Prober, samlClient *saml.Client) int {
	if len(args) == 0 {
		fmt.Fprintf(stdout, "certtide %s\n", version.String())
		return 0
	}

	switch args[0] {
	case "version":
		if len(args) != 1 {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		fmt.Fprintf(stdout, "certtide %s\n", version.String())
		return 0
	case "probe":
		return runProbe(args[1:], stdout, stderr, prober)
	case "audit":
		return runAudit(args[1:], stdout, stderr, auditDeps{})
	case "saml":
		return runSAML(args[1:], stdout, stderr, samlClient)
	case "agent":
		return runAgent(args[1:], stdout, stderr, agentDeps{})
	case "pse":
		fmt.Fprintln(stderr, "certtide pse: not implemented (Week 9)")
		return 1
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
}

func runProbe(args []string, stdout, stderr io.Writer, prober *tlsprobe.Prober) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	port := fs.Int("port", 443, "TCP port to probe")
	timeout := fs.Duration("timeout", 10*time.Second, "probe timeout")
	renewalFlag := fs.Bool("renewal", false, "also classify the TLS renewal state")

	var leadingPositional []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadingPositional = append(leadingPositional, args[0])
		args = args[1:]
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}

	positional := append(leadingPositional, fs.Args()...)
	if len(positional) != 1 {
		fmt.Fprintln(stderr, "usage: certtide probe <hostname> [--port 443] [--timeout 10s] [--renewal]")
		return 2
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "certtide probe: timeout must be greater than 0")
		return 2
	}

	if prober == nil {
		prober = tlsprobe.NewProber(tlsprobe.Prober{})
	}
	resp, err := prober.Probe(context.Background(), positional[0], *port, *timeout)
	if err != nil {
		fmt.Fprintf(stderr, "certtide probe: %v\n", err)
		return 1
	}

	// The renewal assessment is additive: without --renewal the output stays the
	// exact shared ProbeResponse JSON the HTTP server also emits.
	out := probeOutput{ProbeResponse: resp}
	if *renewalFlag {
		assessment := assess.FromProbe(resp)
		out.Renewal = &assessment
	}

	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(out); err != nil {
		fmt.Fprintf(stderr, "certtide probe: %v\n", err)
		return 1
	}
	return 0
}

// probeOutput embeds ProbeResponse so its fields stay flat on the wire, and
// adds the optional renewal assessment. The embedded fields are inlined by
// encoding/json, so the default output is byte-compatible with ProbeResponse.
type probeOutput struct {
	tlsprobe.ProbeResponse
	Renewal *assess.Assessment `json:"renewal,omitempty"`
}

func runSAML(args []string, stdout, stderr io.Writer, client *saml.Client) int {
	fs := flag.NewFlagSet("saml", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Duration("timeout", saml.DefaultTimeout, "fetch timeout")

	var leadingPositional []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadingPositional = append(leadingPositional, args[0])
		args = args[1:]
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}

	positional := append(leadingPositional, fs.Args()...)
	if len(positional) != 1 {
		fmt.Fprintln(stderr, "usage: certtide saml <metadata-url> [--timeout 10s]")
		return 2
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "certtide saml: timeout must be greater than 0")
		return 2
	}

	if client == nil {
		client = &saml.Client{}
	}
	meta, err := client.Fetch(context.Background(), positional[0], *timeout)
	if err != nil {
		fmt.Fprintf(stderr, "certtide saml: %v\n", err)
		return 1
	}

	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(meta); err != nil {
		fmt.Fprintf(stderr, "certtide saml: %v\n", err)
		return 1
	}
	return 0
}
