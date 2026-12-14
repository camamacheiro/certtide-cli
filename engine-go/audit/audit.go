package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/assess"
	"github.com/camamacheiro/certtide-cli/engine-go/renewal"
	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

const (
	// MaxAuditTargets bounds one audit run.
	MaxAuditTargets = 500
	// MaxTargetFileBytes caps target list file reads at 1 MiB.
	MaxTargetFileBytes = 1 << 20
	// DefaultConcurrency bounds parallel endpoint probes.
	DefaultConcurrency = 4
	// MaxConcurrency caps concurrent endpoint probes.
	MaxConcurrency = 16
	// DefaultTimeout is the default per-target probe timeout.
	DefaultTimeout = 10 * time.Second
)

// Target is a validated hostname and allowed TLS port to audit.
type Target struct {
	Hostname string `json:"hostname"`
	Port     int    `json:"port"`
}

// String formats Target as host:port.
func (t Target) String() string {
	return net.JoinHostPort(t.Hostname, strconv.Itoa(t.Port))
}

// Options configures an audit sweep.
type Options struct {
	Prober       *tlsprobe.Prober
	CT           CTFetcher
	Timeout      time.Duration
	Concurrency  int
	AllowPrivate bool
	DisableCT    bool
	Now          func() time.Time
}

// IPFailure captures one resolved IP address that could not produce a usable
// TLS observation during a multi-IP audit probe.
type IPFailure struct {
	IP    string `json:"ip"`
	Error string `json:"error"`
}

// TargetResult captures the combined live probe, CT correlation, term, and
// 47-day readiness assessment for one target.
type TargetResult struct {
	Target      string           `json:"target"`
	Hostname    string           `json:"hostname"`
	Port        int              `json:"port"`
	Status      string           `json:"status"`
	Severity    string           `json:"severity"`
	State       string           `json:"state,omitempty"`
	Reason      string           `json:"reason,omitempty"`
	DueAt       string           `json:"dueAt,omitempty"`
	StalledAt   string           `json:"stalledAt,omitempty"`
	ObservedIPs int              `json:"observedIps"`
	FailedIPs   int              `json:"failedIps,omitempty"`
	IPFailures  []IPFailure      `json:"ipFailures,omitempty"`
	CTStatus    string           `json:"ctStatus"`
	CTProvider  string           `json:"ctProvider,omitempty"`
	CTMatched   int              `json:"ctMatched,omitempty"`
	Issuer      string           `json:"issuer,omitempty"`
	Term        *TermAssessment  `json:"term,omitempty"`
	Readiness   *ReadinessResult `json:"readiness,omitempty"`
	Error       string           `json:"error,omitempty"`
}

// Summary counts outcomes by severity across all audited targets.
type Summary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	Warning  int `json:"warning"`
	Info     int `json:"info"`
	OK       int `json:"ok"`
	Errors   int `json:"errors"`
}

// Report is the top-level JSON and table data model for certtide audit.
type Report struct {
	SchemaVersion int            `json:"schemaVersion"`
	GeneratedAt   string         `json:"generatedAt"`
	Summary       Summary        `json:"summary"`
	Results       []TargetResult `json:"results"`
}

// ParseTargets validates positional hosts and an optional newline-delimited
// target file into a deduplicated slice preserving input order.
func ParseTargets(positional []string, filePath string, defaultPort int, allowPrivate bool) ([]Target, error) {
	if !tlsprobe.IsAllowedProbePort(defaultPort) {
		return nil, fmt.Errorf("port %d is not allowed", defaultPort)
	}

	raw := make([]string, 0, len(positional))
	raw = append(raw, positional...)
	if filePath != "" {
		fromFile, err := readTargetFile(filePath)
		if err != nil {
			return nil, err
		}
		raw = append(raw, fromFile...)
	}
	if len(raw) == 0 {
		return nil, errors.New("at least one target or --file is required")
	}

	seen := make(map[string]struct{}, len(raw))
	targets := make([]Target, 0, len(raw))
	for _, entry := range raw {
		target, err := parseSingleTarget(entry, defaultPort, allowPrivate)
		if err != nil {
			return nil, err
		}
		key := target.String()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		targets = append(targets, target)
		if len(targets) > MaxAuditTargets {
			return nil, fmt.Errorf("too many targets (maximum %d)", MaxAuditTargets)
		}
	}
	return targets, nil
}

func readTargetFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read target file %q: %w", path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, MaxTargetFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read target file %q: %w", path, err)
	}
	if len(data) > MaxTargetFileBytes {
		return nil, fmt.Errorf("target file exceeds %d bytes", MaxTargetFileBytes)
	}

	var out []string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("cannot scan target file %q: %w", path, err)
	}
	return out, nil
}

func parseSingleTarget(raw string, defaultPort int, allowPrivate bool) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, errors.New("empty target")
	}
	host := s
	port := defaultPort
	if strings.HasPrefix(s, "[") || strings.Count(s, ":") == 1 {
		parsedHost, parsedPort, err := net.SplitHostPort(s)
		if err != nil {
			return Target{}, fmt.Errorf("invalid target %q", raw)
		}
		p, err := strconv.Atoi(parsedPort)
		if err != nil || !tlsprobe.IsAllowedProbePort(p) {
			return Target{}, fmt.Errorf("port not allowed in target %q", raw)
		}
		host = parsedHost
		port = p
	} else if strings.Contains(s, ":") {
		return Target{}, fmt.Errorf("invalid target %q", raw)
	}

	var norm string
	var err error
	if allowPrivate {
		norm, err = tlsprobe.NormalizeInternalHostname(host)
	} else {
		norm, err = tlsprobe.NormalizeHostname(host)
	}
	if err != nil {
		return Target{}, fmt.Errorf("invalid target %q: %w", raw, err)
	}
	return Target{Hostname: norm, Port: port}, nil
}

// Run executes bounded concurrent TLS and CT audits across targets in order.
func Run(ctx context.Context, targets []Target, opts Options) Report {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	} else if timeout > tlsprobe.MaxProbeTimeout {
		timeout = tlsprobe.MaxProbeTimeout
	}
	concurrency := opts.Concurrency
	if concurrency < 1 {
		concurrency = DefaultConcurrency
	} else if concurrency > MaxConcurrency {
		concurrency = MaxConcurrency
	}
	if len(targets) < concurrency && len(targets) > 0 {
		concurrency = len(targets)
	}
	prober := opts.Prober
	if prober == nil {
		prober = tlsprobe.NewProber(tlsprobe.Prober{AllowPrivateIPs: opts.AllowPrivate})
	}
	ctClient := opts.CT
	if ctClient == nil {
		ctClient = &HTTPCTClient{}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	results := make([]TargetResult, len(targets))
	jobs := make(chan int, len(targets))
	for i := range targets {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				results[idx] = auditOne(ctx, targets[idx], prober, ctClient, opts.DisableCT, opts.AllowPrivate, timeout, nowFn)
			}
		}()
	}
	wg.Wait()

	summary := Summary{Total: len(results)}
	for _, r := range results {
		switch r.Severity {
		case "critical":
			summary.Critical++
		case "warning":
			summary.Warning++
		case "info":
			summary.Info++
		case "ok":
			summary.OK++
		}
		if r.Status == "error" || r.FailedIPs > 0 || r.Status == "partial" {
			summary.Errors++
		}
	}

	return Report{
		SchemaVersion: 1,
		GeneratedAt:   nowFn().UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z"),
		Summary:       summary,
		Results:       results,
	}
}

type recordingResolver struct {
	base   tlsprobe.Resolver
	mu     sync.Mutex
	looked bool
	addrs  []netip.Addr
	err    error
}

func (r *recordingResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	addrs, err := r.base.LookupNetIP(ctx, network, host)
	r.mu.Lock()
	r.looked = true
	r.addrs = append(r.addrs, addrs...)
	if err != nil {
		r.err = err
	}
	r.mu.Unlock()
	return addrs, err
}

func (r *recordingResolver) snapshot() (looked bool, addrs []netip.Addr, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]netip.Addr, len(r.addrs))
	copy(out, r.addrs)
	return r.looked, out, r.err
}

func auditOne(
	ctx context.Context,
	target Target,
	prober *tlsprobe.Prober,
	ctClient CTFetcher,
	disableCT, allowPrivate bool,
	timeout time.Duration,
	nowFn func() time.Time,
) TargetResult {
	res := TargetResult{
		Target:   target.String(),
		Hostname: target.Hostname,
		Port:     target.Port,
	}

	var targetProber tlsprobe.Prober
	if prober != nil {
		targetProber = *prober
	} else {
		targetProber.AllowPrivateIPs = allowPrivate
	}
	baseResolver := targetProber.Resolver
	if baseResolver == nil {
		baseResolver = net.DefaultResolver
	}
	rec := &recordingResolver{base: baseResolver}
	targetProber.Resolver = rec

	resp, err := targetProber.Probe(ctx, target.Hostname, target.Port, timeout)
	if err != nil {
		res.Status = "error"
		res.Severity = "critical"
		res.CTStatus = "skipped-error"
		res.Error = tlsprobe.ErrInternal
		return res
	}

	certByID := make(map[string]tlsprobe.CertMetadata, len(resp.Certs))
	for _, c := range resp.Certs {
		certByID[c.ID] = c
	}

	usable, failures := splitProbeIPs(resp, certByID)
	if len(usable) == 0 {
		res.Status = "error"
		res.Severity = "critical"
		res.CTStatus = "skipped-error"
		if len(failures) > 0 {
			res.FailedIPs = len(failures)
			res.IPFailures = failures
		}
		if resp.Error != "" {
			res.Error = resp.Error
		} else {
			res.Error = string(assess.ReasonNoUsableObservation)
		}
		return res
	}

	nowUTC := resp.ObservedAt
	if _, parseErr := parseWholeUTC(nowUTC, "observedAt"); parseErr != nil {
		nowUTC = nowFn().UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z")
	}

	looked, resolvedAddrs, resolveErr := rec.snapshot()
	ctStatus, ctProvider, ctCerts := fetchCTForTarget(
		ctx,
		target,
		resp,
		ctClient,
		disableCT,
		allowPrivate || targetProber.AllowPrivateIPs,
		looked,
		resolvedAddrs,
		resolveErr,
	)
	res.CTStatus = ctStatus
	res.CTProvider = ctProvider

	classified, readinessCerts, err := classifyWithCT(nowUTC, resp, usable, certByID, ctStatus, ctCerts)
	if err != nil {
		res.Status = "error"
		res.Severity = "critical"
		res.Error = string(assess.ReasonInconsistentEvidence)
		return res
	}

	primaryCert, ok := certByID[classified.CertID]
	if !ok {
		res.Status = "error"
		res.Severity = "critical"
		res.Error = string(assess.ReasonInconsistentEvidence)
		return res
	}

	term, err := AssessTerm(nowUTC, primaryCert.NotBefore, primaryCert.NotAfter)
	if err != nil {
		res.Status = "error"
		res.Severity = "critical"
		res.Error = string(assess.ReasonInconsistentEvidence)
		return res
	}
	readiness, err := AssessReadiness(nowUTC, primaryCert.ID, readinessCerts)
	if err != nil {
		// Fall back to Day-1 readiness on the primary certificate alone if CT
		// contained malformed fields while still reporting the renewal verdict.
		readiness, err = AssessReadiness(nowUTC, primaryCert.ID, []ReadinessCert{{
			ID:        primaryCert.ID,
			Names:     primaryCert.Names,
			Issuer:    primaryCert.Issuer,
			NotBefore: primaryCert.NotBefore,
			NotAfter:  primaryCert.NotAfter,
		}})
		if err != nil {
			res.Status = "error"
			res.Severity = "critical"
			res.Error = string(assess.ReasonInconsistentEvidence)
			return res
		}
	}

	sev := severityFor(classified.State, term, readiness)
	if len(failures) > 0 || resp.Error != "" {
		res.Status = "partial"
		res.FailedIPs = len(failures)
		res.IPFailures = failures
		if len(failures) > 0 {
			res.Error = "partial_probe_failure"
		} else {
			res.Error = resp.Error
		}
		if sev == "ok" || sev == "info" {
			sev = "warning"
		}
	} else {
		res.Status = "ok"
	}
	res.State = string(classified.State)
	res.Reason = classified.Reason
	res.DueAt = classified.DueAt
	res.StalledAt = classified.StalledAt
	res.ObservedIPs = classified.ObservedIPs
	res.CTMatched = classified.CTMatched
	res.Issuer = primaryCert.Issuer
	res.Term = &term
	res.Readiness = &readiness
	res.Severity = sev
	return res
}

type classifiedOutput struct {
	State       renewal.State
	Reason      string
	CertID      string
	DueAt       string
	StalledAt   string
	ObservedIPs int
	CTMatched   int
}

func splitProbeIPs(resp tlsprobe.ProbeResponse, certByID map[string]tlsprobe.CertMetadata) ([]renewal.ServedObservation, []IPFailure) {
	usable := make([]renewal.ServedObservation, 0, len(resp.IPs))
	var failures []IPFailure
	for _, ip := range resp.IPs {
		if !ip.Dialed || ip.CertID == "" || ip.ChainValid == nil || ip.HostnameValid == nil {
			errCode := ip.Error
			if errCode == "" {
				errCode = string(assess.ReasonNoUsableObservation)
			}
			failures = append(failures, IPFailure{IP: ip.IP, Error: errCode})
			continue
		}
		if _, ok := certByID[ip.CertID]; !ok {
			failures = append(failures, IPFailure{IP: ip.IP, Error: string(assess.ReasonInconsistentEvidence)})
			continue
		}
		obsAt := ip.ObservedAt
		if obsAt == "" {
			obsAt = resp.ObservedAt
		}
		usable = append(usable, renewal.ServedObservation{
			IP:            ip.IP,
			CertID:        ip.CertID,
			ObservedAt:    obsAt,
			ChainValid:    *ip.ChainValid,
			HostnameValid: *ip.HostnameValid,
		})
	}
	return usable, failures
}

func fetchCTForTarget(
	ctx context.Context,
	target Target,
	resp tlsprobe.ProbeResponse,
	ctClient CTFetcher,
	disableCT, allowPrivate, looked bool,
	resolvedAddrs []netip.Addr,
	resolveErr error,
) (string, string, []CTCert) {
	if disableCT {
		return "disabled", "", nil
	}
	if allowPrivate ||
		!looked ||
		resolveErr != nil ||
		len(resolvedAddrs) == 0 ||
		anyNonPublicAddr(resolvedAddrs) ||
		anyNonPublicProbedIP(resp.IPs) {
		return "skipped-private", "", nil
	}
	if _, err := tlsprobe.NormalizeHostname(target.Hostname); err != nil {
		return "skipped-private", "", nil
	}
	certs, provider, err := ctClient.Fetch(ctx, target.Hostname)
	if err != nil {
		return "unavailable", "", nil
	}
	return "ok", provider, certs
}

func anyNonPublicAddr(addrs []netip.Addr) bool {
	for _, addr := range addrs {
		if !addr.IsValid() || !tlsprobe.IsPublicIP(addr.Unmap()) {
			return true
		}
	}
	return false
}

func anyNonPublicProbedIP(ips []tlsprobe.IPProbeResult) bool {
	for _, ip := range ips {
		addr, err := netip.ParseAddr(ip.IP)
		if err != nil {
			return true
		}
		if !tlsprobe.IsPublicIP(addr.Unmap()) {
			return true
		}
	}
	return false
}

func classifyWithCT(
	nowUTC string,
	resp tlsprobe.ProbeResponse,
	served []renewal.ServedObservation,
	certByID map[string]tlsprobe.CertMetadata,
	ctStatus string,
	ctCerts []CTCert,
) (classifiedOutput, []ReadinessCert, error) {
	if ctStatus != "ok" {
		assessed := assess.FromProbe(resp)
		if assessed.Status != assess.StatusClassified {
			return classifiedOutput{}, nil, errors.New(assessed.Reason)
		}
		obsIPs := 0
		if assessed.ObservedIPs != nil {
			obsIPs = *assessed.ObservedIPs
		}
		primary := certByID[assessed.CertID]
		return classifiedOutput{
			State:       assessed.State,
			Reason:      assessed.Reason,
			CertID:      assessed.CertID,
			DueAt:       assessed.DueAt,
			ObservedIPs: obsIPs,
		}, []ReadinessCert{{
			ID:        primary.ID,
			Names:     primary.Names,
			Issuer:    primary.Issuer,
			NotBefore: primary.NotBefore,
			NotAfter:  primary.NotAfter,
		}}, nil
	}

	ctCerts = dedupeCTCerts(ctCerts)
	certs := make([]renewal.TlsCert, 0, len(resp.Certs)+len(ctCerts))
	liveUsed := make(map[string]struct{}, len(served))
	liveList := make([]tlsprobe.CertMetadata, 0, len(served))
	for _, s := range served {
		if _, seen := liveUsed[s.CertID]; seen {
			continue
		}
		liveUsed[s.CertID] = struct{}{}
		c := certByID[s.CertID]
		liveList = append(liveList, c)
		certs = append(certs, renewal.TlsCert{
			ID:        c.ID,
			Names:     c.Names,
			NotBefore: c.NotBefore,
			NotAfter:  c.NotAfter,
			AKI:       c.AKI,
			Serial:    c.Serial,
		})
	}

	issued := make([]renewal.IssuedCert, 0, len(ctCerts))
	seenIssued := make(map[string]struct{}, len(ctCerts))
	ctExtraMeta := make(map[string]ReadinessCert, len(ctCerts))
	matchedLive := 0

	for _, ct := range ctCerts {
		if liveID, matched := matchCTToLive(ct, liveList); matched {
			if _, ok := seenIssued[liveID]; !ok {
				seenIssued[liveID] = struct{}{}
				issued = append(issued, renewal.IssuedCert{CertID: liveID, SeenAt: ct.SeenAt})
				matchedLive++
			}
			continue
		}
		ctID := ctCertID(ct)
		if _, dup := seenIssued[ctID]; dup {
			continue
		}
		if _, collides := certByID[ctID]; collides {
			continue
		}
		seenIssued[ctID] = struct{}{}
		certs = append(certs, renewal.TlsCert{
			ID:        ctID,
			Names:     ct.Names,
			NotBefore: ct.NotBefore,
			NotAfter:  ct.NotAfter,
			Serial:    ct.Serial,
		})
		issued = append(issued, renewal.IssuedCert{CertID: ctID, SeenAt: ct.SeenAt})
		ctExtraMeta[ctID] = ReadinessCert{
			ID:        ctID,
			Names:     ct.Names,
			Issuer:    ct.Issuer,
			NotBefore: ct.NotBefore,
			NotAfter:  ct.NotAfter,
		}
	}

	result, err := renewal.Classify(renewal.RenewalInput{
		Now:      nowUTC,
		Hostname: resp.Hostname,
		Certs:    certs,
		Served:   served,
		Issued:   issued,
	}, nil)
	if err != nil {
		return classifiedOutput{}, nil, err
	}

	primary := certByID[result.CertID]
	primaryKey := canonicalSANKey(primary.Names)
	readinessCerts := []ReadinessCert{{
		ID:        primary.ID,
		Names:     primary.Names,
		Issuer:    primary.Issuer,
		NotBefore: primary.NotBefore,
		NotAfter:  primary.NotAfter,
	}}
	for _, meta := range ctExtraMeta {
		if canonicalSANKey(meta.Names) != primaryKey {
			continue
		}
		if meta.NotBefore > nowUTC {
			continue
		}
		readinessCerts = append(readinessCerts, meta)
	}

	return classifiedOutput{
		State:       result.State,
		Reason:      string(result.Reason),
		CertID:      result.CertID,
		DueAt:       result.DueAt,
		StalledAt:   result.StalledAt,
		ObservedIPs: countUniqueServedIPs(served, nowUTC),
		CTMatched:   matchedLive + len(ctExtraMeta),
	}, readinessCerts, nil
}

func matchCTToLive(ct CTCert, liveList []tlsprobe.CertMetadata) (string, bool) {
	ctCertSHA, hasCTCertSHA := normalizeCTSHA256(ct.CertSHA256)
	ctTBS, hasCTTBS := normalizeCTSHA256(ct.TBSSHA256)
	ctPubKey, hasCTPubKey := normalizeCTSHA256(ct.PubKeySHA256)
	ctSerial := CanonicalSerial(ct.Serial)
	ctKey := canonicalSANKey(ct.Names)

	for _, live := range liveList {
		liveIDLower := strings.ToLower(strings.TrimSpace(live.ID))
		if hasCTCertSHA && isSHA256Hex(liveIDLower) && ctCertSHA == liveIDLower {
			return live.ID, true
		}

		liveTBS := strings.ToLower(strings.TrimSpace(live.TBSSHA256))
		if hasCTTBS && isSHA256Hex(liveTBS) {
			if ctTBS == liveTBS {
				return live.ID, true
			}
			continue
		}

		livePubKey, hasLivePubKey := normalizeCTSHA256(live.PubKeySHA256)
		if hasCTPubKey && hasLivePubKey && ctPubKey != livePubKey {
			continue
		}

		if ct.NotBefore != live.NotBefore || ct.NotAfter != live.NotAfter {
			continue
		}

		liveSerial := CanonicalSerial(live.Serial)
		if ctSerial != "" && liveSerial != "" {
			if ctSerial == liveSerial {
				return live.ID, true
			}
			continue
		}

		if hasCTPubKey && hasLivePubKey {
			if ctPubKey == livePubKey && ctKey == canonicalSANKey(live.Names) {
				return live.ID, true
			}
			continue
		}

		if hasCTCertSHA && isSHA256Hex(liveIDLower) {
			continue
		}

		if ctKey == canonicalSANKey(live.Names) {
			return live.ID, true
		}
	}
	return "", false
}

func ctCertID(ct CTCert) string {
	pubKey, _ := normalizeCTSHA256(ct.PubKeySHA256)
	h := sha256.Sum256([]byte(canonicalSANKey(ct.Names) + "\x00" + ctIdentity(ct) + "\x00" + pubKey + "\x00" + ct.NotBefore + "\x00" + ct.NotAfter))
	return "ct:" + hex.EncodeToString(h[:8])
}

func countUniqueServedIPs(served []renewal.ServedObservation, nowUTC string) int {
	seen := make(map[string]struct{}, len(served))
	for _, obs := range served {
		if obs.ObservedAt <= nowUTC {
			seen[obs.IP] = struct{}{}
		}
	}
	return len(seen)
}

func severityFor(state renewal.State, term TermAssessment, readiness ReadinessResult) string {
	switch state {
	case renewal.StateExpired, renewal.StateChainBroken, renewal.StateHostnameMismatch:
		return "critical"
	case renewal.StatePartialDeploy, renewal.StateIssuedNotDeployed, renewal.StateStalled:
		return "warning"
	case renewal.StateRenewalDue:
		return "info"
	}
	if term.Verdict == "over-cap" {
		return "info"
	}
	if readiness.Band != nil && *readiness.Band == BandNotReady {
		return "info"
	}
	return "ok"
}

// ShouldFail evaluates whether the audit report breaches the configured --fail-on threshold.
func ShouldFail(report Report, failOn string) (bool, error) {
	switch failOn {
	case "none":
		return false, nil
	case "critical":
		return report.Summary.Critical > 0, nil
	case "warning":
		return report.Summary.Critical+report.Summary.Warning > 0, nil
	case "all":
		return report.Summary.Critical+report.Summary.Warning+report.Summary.Info > 0, nil
	default:
		return false, fmt.Errorf("invalid --fail-on value %q (use warning, critical, all, or none)", failOn)
	}
}
