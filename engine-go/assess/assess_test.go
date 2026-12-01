package assess

import (
	"testing"

	"github.com/camamacheiro/certtide-cli/engine-go/renewal"
	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

const (
	nowA   = "2026-06-01T00:00:00Z" // before renewal window
	dueA   = "2026-07-01T00:00:00Z" // inside renewal window
	stallA = "2026-07-20T00:00:00Z" // past stall point
	expA   = "2026-08-01T00:00:00Z" // after notAfter
)

// certA is a 90-day certificate: renewal due at 2026-06-30, stall at 2026-07-15.
var certA = tlsprobe.CertMetadata{
	ID: "cert-a", Names: []string{"app.example.com"},
	NotBefore: "2026-05-01T00:00:00Z", NotAfter: "2026-07-30T00:00:00Z",
}

// certB expires before certA, so it is the primary (earliest notAfter) when both
// are served.
var certB = tlsprobe.CertMetadata{
	ID: "cert-b", Names: []string{"app.example.com"},
	NotBefore: "2026-05-01T00:00:00Z", NotAfter: "2026-07-20T00:00:00Z",
}

func observation(ip, certID, observedAt string, chainValid, hostnameValid bool) tlsprobe.IPProbeResult {
	cv, hv := chainValid, hostnameValid
	return tlsprobe.IPProbeResult{
		IP: ip, Family: "ipv4", Dialed: true, ObservedAt: observedAt, CertID: certID,
		ChainValid: &cv, HostnameValid: &hv,
	}
}

func probeResponse(now string, certs []tlsprobe.CertMetadata, ips []tlsprobe.IPProbeResult) tlsprobe.ProbeResponse {
	return tlsprobe.ProbeResponse{
		Hostname: "app.example.com", Port: 443, ObservedAt: now, Certs: certs, IPs: ips,
	}
}

func wantClassified(t *testing.T, got Assessment, state renewal.State, reason string, certID, dueAt string, observedIPs int) {
	t.Helper()
	if got.Status != StatusClassified {
		t.Fatalf("status = %q, want %q (assessment %+v)", got.Status, StatusClassified, got)
	}
	if got.State != state {
		t.Fatalf("state = %q, want %q", got.State, state)
	}
	if got.Reason != reason {
		t.Fatalf("reason = %q, want %q", got.Reason, reason)
	}
	if got.CertID != certID {
		t.Fatalf("certId = %q, want %q", got.CertID, certID)
	}
	if got.DueAt != dueAt {
		t.Fatalf("dueAt = %q, want %q", got.DueAt, dueAt)
	}
	if got.ObservedIPs == nil || *got.ObservedIPs != observedIPs {
		t.Fatalf("observedIps = %v, want %d", got.ObservedIPs, observedIPs)
	}
	if got.PastStallPoint == nil {
		t.Fatal("pastStallPoint = nil, want a bool")
	}
	if got.CTEvidence != "unavailable" {
		t.Fatalf("ctEvidence = %q, want unavailable", got.CTEvidence)
	}
}

func TestClassifiedStates(t *testing.T) {
	tests := []struct {
		name        string
		now         string
		certs       []tlsprobe.CertMetadata
		ips         []tlsprobe.IPProbeResult
		state       renewal.State
		reason      string
		certID      string
		dueAt       string
		observedIPs int
		stalled     bool
	}{
		{
			name: "healthy before renewal window", now: nowA,
			certs: []tlsprobe.CertMetadata{certA},
			ips:   []tlsprobe.IPProbeResult{observation("1.1.1.1", "cert-a", nowA, true, true)},
			state: renewal.StateHealthy, reason: string(renewal.ReasonBeforeRenewalWindow),
			certID: "cert-a", dueAt: "2026-06-30T00:00:00Z", observedIPs: 1,
		},
		{
			name: "renewal-due inside window", now: dueA,
			certs: []tlsprobe.CertMetadata{certA},
			ips:   []tlsprobe.IPProbeResult{observation("1.1.1.1", "cert-a", dueA, true, true)},
			state: renewal.StateRenewalDue, reason: string(renewal.ReasonRenewalWindowOpen),
			certID: "cert-a", dueAt: "2026-06-30T00:00:00Z", observedIPs: 1,
		},
		{
			name: "past stall point downgraded to renewal-due", now: stallA,
			certs: []tlsprobe.CertMetadata{certA},
			ips:   []tlsprobe.IPProbeResult{observation("1.1.1.1", "cert-a", stallA, true, true)},
			state: renewal.StateRenewalDue, reason: string(renewal.ReasonRenewalWindowOpen),
			certID: "cert-a", dueAt: "2026-06-30T00:00:00Z", observedIPs: 1, stalled: true,
		},
		{
			name: "expired", now: expA,
			certs: []tlsprobe.CertMetadata{certA},
			ips:   []tlsprobe.IPProbeResult{observation("1.1.1.1", "cert-a", expA, true, true)},
			state: renewal.StateExpired, reason: string(renewal.ReasonCertExpired),
			certID: "cert-a", dueAt: "2026-06-30T00:00:00Z", observedIPs: 1,
		},
		{
			name: "chain-broken", now: nowA,
			certs: []tlsprobe.CertMetadata{certA},
			ips:   []tlsprobe.IPProbeResult{observation("1.1.1.1", "cert-a", nowA, false, true)},
			state: renewal.StateChainBroken, reason: string(renewal.ReasonChainInvalid),
			certID: "cert-a", dueAt: "2026-06-30T00:00:00Z", observedIPs: 1,
		},
		{
			name: "hostname-mismatch", now: nowA,
			certs: []tlsprobe.CertMetadata{certA},
			ips:   []tlsprobe.IPProbeResult{observation("1.1.1.1", "cert-a", nowA, true, false)},
			state: renewal.StateHostnameMismatch, reason: string(renewal.ReasonHostnameInvalid),
			certID: "cert-a", dueAt: "2026-06-30T00:00:00Z", observedIPs: 1,
		},
		{
			name: "partial-deploy across two IPs", now: nowA,
			certs: []tlsprobe.CertMetadata{certA, certB},
			ips: []tlsprobe.IPProbeResult{
				observation("1.1.1.1", "cert-a", nowA, true, true),
				observation("2.2.2.2", "cert-b", nowA, true, true),
			},
			state: renewal.StatePartialDeploy, reason: string(renewal.ReasonMixedCertsAcrossIPs),
			certID: "cert-b", dueAt: "2026-06-23T08:00:00Z", observedIPs: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FromProbe(probeResponse(tt.now, tt.certs, tt.ips))
			wantClassified(t, got, tt.state, tt.reason, tt.certID, tt.dueAt, tt.observedIPs)
			if *got.PastStallPoint != tt.stalled {
				t.Fatalf("pastStallPoint = %v, want %v", *got.PastStallPoint, tt.stalled)
			}
		})
	}
}

func TestIgnoredObservations(t *testing.T) {
	// One usable observation and one with no chain/hostname verdict.
	resp := probeResponse(nowA, []tlsprobe.CertMetadata{certA}, []tlsprobe.IPProbeResult{
		observation("1.1.1.1", "cert-a", nowA, true, true),
		{IP: "2.2.2.2", Family: "ipv4", Dialed: true, ObservedAt: nowA, CertID: "cert-a"},
	})
	got := FromProbe(resp)
	wantClassified(t, got, renewal.StateHealthy, string(renewal.ReasonBeforeRenewalWindow), "cert-a", "2026-06-30T00:00:00Z", 1)
	if got.IgnoredObservations != 1 {
		t.Fatalf("ignoredObservations = %d, want 1", got.IgnoredObservations)
	}
}

func TestNoUsableObservation(t *testing.T) {
	got := FromProbe(probeResponse(nowA, nil, []tlsprobe.IPProbeResult{
		{IP: "1.1.1.1", Family: "ipv4", Dialed: true, ObservedAt: nowA, Error: tlsprobe.ErrDialFailed},
	}))
	if got.Status != StatusNoEvidence || got.Reason != string(ReasonNoUsableObservation) {
		t.Fatalf("assessment = %+v, want no-evidence / no-usable-observation", got)
	}
	if got.IgnoredObservations != 1 {
		t.Fatalf("ignoredObservations = %d, want 1", got.IgnoredObservations)
	}
}

func TestInconsistentEvidence(t *testing.T) {
	// Served names a certificate that is not in the response certificate list.
	got := FromProbe(probeResponse(nowA, []tlsprobe.CertMetadata{certA}, []tlsprobe.IPProbeResult{
		observation("1.1.1.1", "cert-x", nowA, true, true),
	}))
	if got.Status != StatusNoEvidence || got.Reason != string(ReasonInconsistentEvidence) {
		t.Fatalf("assessment = %+v, want no-evidence / inconsistent-evidence", got)
	}
}

func TestFutureOnlyObservation(t *testing.T) {
	// The only observation is after the probe instant; the classifier rejects it.
	resp := probeResponse(nowA, []tlsprobe.CertMetadata{certA}, []tlsprobe.IPProbeResult{
		observation("1.1.1.1", "cert-a", "2026-06-02T00:00:00Z", true, true),
	})
	got := FromProbe(resp)
	if got.Status != StatusNoEvidence || got.Reason != string(ReasonInconsistentEvidence) {
		t.Fatalf("assessment = %+v, want no-evidence / inconsistent-evidence", got)
	}
	if got.IgnoredObservations != 0 {
		t.Fatalf("ignoredObservations = %d, want 0", got.IgnoredObservations)
	}
}

func TestCertListLimitedToServed(t *testing.T) {
	// certB is present but invalid (notAfter before notBefore) and not served, so
	// it must be excluded and cannot fail classification.
	bad := tlsprobe.CertMetadata{ID: "cert-b", Names: []string{"app.example.com"}, NotBefore: "2026-07-30T00:00:00Z", NotAfter: "2026-05-01T00:00:00Z"}
	got := FromProbe(probeResponse(nowA, []tlsprobe.CertMetadata{certA, bad}, []tlsprobe.IPProbeResult{
		observation("1.1.1.1", "cert-a", nowA, true, true),
	}))
	wantClassified(t, got, renewal.StateHealthy, string(renewal.ReasonBeforeRenewalWindow), "cert-a", "2026-06-30T00:00:00Z", 1)
}
