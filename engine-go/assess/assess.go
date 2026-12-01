// Package assess maps a tlsprobe.ProbeResponse onto the shared renewal
// classifier (engine-go/renewal), mirroring the Worker adapter in
// the Worker renewal adapter. It is pure: no clock, no network, no I/O.
//
// One probe can only decide the states that need no Certificate Transparency
// history. A single observation never supplies `issued` certificates, so
// `issued-not-deployed` cannot occur, and a past stall point is reported as
// `renewal-due` with pastStallPoint=true instead of `stalled`.
package assess

import (
	"time"

	"github.com/camamacheiro/certtide-cli/engine-go/renewal"
	"github.com/camamacheiro/certtide-cli/engine-go/tlsprobe"
)

// Status is the outcome of one assessment.
type Status string

const (
	StatusClassified Status = "classified"
	StatusNoEvidence Status = "no-evidence"
)

// NoEvidenceReason is the fixed reason for a no-evidence outcome.
type NoEvidenceReason string

const (
	ReasonNoUsableObservation  NoEvidenceReason = "no-usable-observation"
	ReasonInconsistentEvidence NoEvidenceReason = "inconsistent-evidence"
)

// Assessment is the JSON shape shared with the Worker adapter. A classified
// assessment carries the state and timing; a no-evidence one carries only the
// fixed reason and the ignored-observation count.
type Assessment struct {
	Status Status `json:"status"`

	State  renewal.State     `json:"state,omitempty"`
	Reason string            `json:"reason,omitempty"`
	CertID string            `json:"certId,omitempty"`
	DueAt  string            `json:"dueAt,omitempty"`
	Ari    renewal.AriStatus `json:"ari,omitempty"`
	Capped *bool             `json:"capped,omitempty"`

	// PastStallPoint is true when the lifetime-based stall point has passed.
	// CT history is unavailable, so such a result reports renewal-due.
	PastStallPoint *bool  `json:"pastStallPoint,omitempty"`
	CTEvidence     string `json:"ctEvidence,omitempty"`
	// ObservedIPs counts the distinct IPs whose observation the classifier used.
	ObservedIPs *int `json:"observedIps,omitempty"`

	IgnoredObservations int `json:"ignoredObservations"`
}

func noEvidence(reason NoEvidenceReason, ignored int) Assessment {
	return Assessment{Status: StatusNoEvidence, Reason: string(reason), IgnoredObservations: ignored}
}

// FromProbe classifies one probed endpoint at the probe's own observation
// instant. An IP observation counts only when it names a certificate and
// records both a chain and a hostname verdict; anything else is ignored, never
// read as valid. Evidence that is inconsistent with the certificate list
// reports no-evidence instead of a state.
func FromProbe(resp tlsprobe.ProbeResponse) Assessment {
	byID := make(map[string]tlsprobe.CertMetadata, len(resp.Certs))
	for _, cert := range resp.Certs {
		byID[cert.ID] = cert
	}

	served := make([]renewal.ServedObservation, 0, len(resp.IPs))
	ignored := 0
	for _, ip := range resp.IPs {
		if ip.CertID == "" || ip.ChainValid == nil || ip.HostnameValid == nil {
			ignored++
			continue
		}
		observedAt := ip.ObservedAt
		if observedAt == "" {
			observedAt = resp.ObservedAt
		}
		served = append(served, renewal.ServedObservation{
			IP:            ip.IP,
			CertID:        ip.CertID,
			ObservedAt:    observedAt,
			ChainValid:    *ip.ChainValid,
			HostnameValid: *ip.HostnameValid,
		})
	}
	if len(served) == 0 {
		return noEvidence(ReasonNoUsableObservation, ignored)
	}

	used := make(map[string]bool, len(served))
	certs := make([]renewal.TlsCert, 0, len(served))
	for _, obs := range served {
		if used[obs.CertID] {
			continue
		}
		used[obs.CertID] = true
		cert, ok := byID[obs.CertID]
		if !ok {
			return noEvidence(ReasonInconsistentEvidence, ignored)
		}
		certs = append(certs, renewal.TlsCert{
			ID:        cert.ID,
			Names:     cert.Names,
			NotBefore: cert.NotBefore,
			NotAfter:  cert.NotAfter,
			AKI:       cert.AKI,
			Serial:    cert.Serial,
		})
	}

	result, err := renewal.Classify(renewal.RenewalInput{
		Now:      resp.ObservedAt,
		Hostname: resp.Hostname,
		Certs:    certs,
		Served:   served,
	}, nil)
	if err != nil {
		return noEvidence(ReasonInconsistentEvidence, ignored)
	}

	// Without CT history a stall is only visible as a flag, so report the
	// timing state instead of `stalled`.
	pastStall := result.State == renewal.StateStalled
	state := result.State
	reason := string(result.Reason)
	if pastStall {
		state = renewal.StateRenewalDue
		if result.Ari == renewal.AriUsed {
			reason = string(renewal.ReasonARIWindowOpen)
		} else {
			reason = string(renewal.ReasonRenewalWindowOpen)
		}
	}

	observedIPs := 0
	counted := make(map[string]bool, len(served))
	for _, obs := range served {
		if counted[obs.IP] || !atOrBefore(obs.ObservedAt, resp.ObservedAt) {
			continue
		}
		counted[obs.IP] = true
		observedIPs++
	}

	past := pastStall
	ips := observedIPs
	return Assessment{
		Status:              StatusClassified,
		State:               state,
		Reason:              reason,
		CertID:              result.CertID,
		DueAt:               result.DueAt,
		Ari:                 result.Ari,
		Capped:              result.Capped,
		PastStallPoint:      &past,
		CTEvidence:          "unavailable",
		ObservedIPs:         &ips,
		IgnoredObservations: ignored,
	}
}

// atOrBefore reports whether value is at or before now. Both are contract
// timestamps (whole-second UTC); a value that does not parse falls back to the
// lexicographic comparison the Worker adapter uses.
func atOrBefore(value, now string) bool {
	v, err := time.Parse("2006-01-02T15:04:05Z", value)
	if err != nil {
		return value <= now
	}
	n, err := time.Parse("2006-01-02T15:04:05Z", now)
	if err != nil {
		return value <= now
	}
	return !v.After(n)
}
