package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/audit"
	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

type auditDeps struct {
	Prober *tlsprobe.Prober
	CT     audit.CTFetcher
	Now    func() time.Time
}

const auditUsage = "usage: certtide audit [hosts...] [--file hosts.txt] [--port 443] [--timeout 10s] [--concurrency 4] [--format table|json] [--no-ct] [--allow-private] [--fail-on warning|critical|all|none]"

func splitAuditArgs(args []string) (flagArgs, positional []string) {
	valueFlags := map[string]bool{
		"-file":         true,
		"--file":        true,
		"-port":         true,
		"--port":        true,
		"-timeout":      true,
		"--timeout":     true,
		"-concurrency":  true,
		"--concurrency": true,
		"-format":       true,
		"--format":      true,
		"-fail-on":      true,
		"--fail-on":     true,
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") {
			flagArgs = append(flagArgs, arg)
			if !strings.Contains(arg, "=") && valueFlags[arg] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	return flagArgs, positional
}

func runAudit(args []string, stdout, stderr io.Writer, deps auditDeps) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "newline-delimited host target file")
	port := fs.Int("port", 443, "default TCP port (443, 465, 636, 993, 995, 8443)")
	timeout := fs.Duration("timeout", audit.DefaultTimeout, "per-target probe timeout")
	concurrency := fs.Int("concurrency", audit.DefaultConcurrency, "max concurrent target probes (1..16)")
	format := fs.String("format", "table", "output format: table or json")
	jsonOut := fs.Bool("json", false, "shorthand for --format json")
	noCT := fs.Bool("no-ct", false, "skip Certificate Transparency history lookup")
	allowPrivate := fs.Bool("allow-private", false, "allow RFC 1918/RFC 4193 probing (skips public CT lookup)")
	failOn := fs.String("fail-on", "warning", "fail threshold: warning, critical, all, or none")

	flagArgs, positional := splitAuditArgs(args)
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	positional = append(positional, fs.Args()...)

	if *timeout <= 0 || *timeout > tlsprobe.MaxProbeTimeout {
		fmt.Fprintf(stderr, "certtide audit: timeout must be > 0 and <= %s\n", tlsprobe.MaxProbeTimeout)
		return 2
	}
	if *concurrency < 1 || *concurrency > audit.MaxConcurrency {
		fmt.Fprintf(stderr, "certtide audit: concurrency must be 1..%d\n", audit.MaxConcurrency)
		return 2
	}
	if *jsonOut {
		*format = "json"
	}
	if *format != "table" && *format != "json" {
		fmt.Fprintf(stderr, "certtide audit: invalid --format %q (use table or json)\n", *format)
		return 2
	}
	if _, err := audit.ShouldFail(audit.Report{}, *failOn); err != nil {
		fmt.Fprintf(stderr, "certtide audit: %v\n", err)
		return 2
	}

	targets, err := audit.ParseTargets(positional, *filePath, *port, *allowPrivate)
	if err != nil {
		fmt.Fprintf(stderr, "certtide audit: %v\n", err)
		fmt.Fprintln(stderr, auditUsage)
		return 2
	}

	prober := deps.Prober
	if prober == nil {
		prober = tlsprobe.NewProber(tlsprobe.Prober{AllowPrivateIPs: *allowPrivate})
	}
	report := audit.Run(context.Background(), targets, audit.Options{
		Prober:       prober,
		CT:           deps.CT,
		Timeout:      *timeout,
		Concurrency:  *concurrency,
		AllowPrivate: *allowPrivate,
		DisableCT:    *noCT,
		Now:          deps.Now,
	})

	switch *format {
	case "json":
		if err := audit.WriteJSON(stdout, report); err != nil {
			fmt.Fprintf(stderr, "certtide audit: %v\n", err)
			return 1
		}
	default:
		if err := audit.WriteTable(stdout, report); err != nil {
			fmt.Fprintf(stderr, "certtide audit: %v\n", err)
			return 1
		}
	}

	failed, err := audit.ShouldFail(report, *failOn)
	if err != nil {
		fmt.Fprintf(stderr, "certtide audit: %v\n", err)
		return 2
	}
	if failed {
		return 1
	}
	return 0
}
