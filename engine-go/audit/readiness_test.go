package audit

import (
	"testing"
)

func TestAssessTermBoundariesAndMilestones(t *testing.T) {
	// Before 2026-03-15 -> capAtIssue 398d; after 2027-03-15 -> capInForce 100d; nextMilestone 47d.
	term, err := AssessTerm("2027-04-01T00:00:00Z", "2026-01-01T00:00:00Z", "2027-04-11T00:00:00Z")
	if err != nil {
		t.Fatalf("AssessTerm error: %v", err)
	}
	if term.DaysRemaining != 10 || term.Expired {
		t.Fatalf("daysRemaining=%d expired=%v, want 10/false", term.DaysRemaining, term.Expired)
	}
	if term.CapAtIssueDays != 398 || term.CapInForceDays != 100 || term.Verdict != "over-cap" {
		// 2026-01-01 -> 2027-04-11 is 465 days > 398d.
		t.Fatalf("term=%+v, want capAtIssue=398 capInForce=100 over-cap", term)
	}
	if term.NextMilestone == nil || term.NextMilestone.MaxValidityDays != 47 || term.NextMilestone.From != "2029-03-15" {
		t.Fatalf("nextMilestone=%+v, want 47d on 2029-03-15", term.NextMilestone)
	}

	// Exact cap boundary: exactly 200 days is within-cap; 200 days + 1 second is over-cap.
	within, err := AssessTerm("2026-04-01T00:00:00Z", "2026-03-15T00:00:00Z", "2026-10-01T00:00:00Z")
	if err != nil {
		t.Fatalf("within AssessTerm error: %v", err)
	}
	if within.TermDays != 200 || within.CapAtIssueDays != 200 || within.Verdict != "within-cap" {
		t.Fatalf("within=%+v, want 200d within-cap", within)
	}

	overOneSec, err := AssessTerm("2026-04-01T00:00:00Z", "2026-03-15T00:00:00Z", "2026-10-01T00:00:01Z")
	if err != nil {
		t.Fatalf("overOneSec AssessTerm error: %v", err)
	}
	if overOneSec.Verdict != "over-cap" {
		t.Fatalf("verdict=%q, want over-cap for 200d+1s", overOneSec.Verdict)
	}

	// Expired boundary: end == now marks Expired=true.
	expired, err := AssessTerm("2027-01-01T00:00:00Z", "2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z")
	if err != nil {
		t.Fatalf("expired AssessTerm error: %v", err)
	}
	if !expired.Expired || expired.DaysRemaining != 0 {
		t.Fatalf("expired=%+v, want Expired=true DaysRemaining=0", expired)
	}
}

func TestClassifyIssuerEscapesAndManualFallback(t *testing.T) {
	kind, org, err := ClassifyIssuer("CN=E6,O=Let's Encrypt,C=US")
	if err != nil || kind != IssuerACME || org != "Let's Encrypt" {
		t.Fatalf("got (%q,%q,%v), want acme / Let's Encrypt", kind, org, err)
	}

	// Escaped comma inside manual organization name must stay a single O= value.
	kind, org, err = ClassifyIssuer(`CN=Corp CA,O=Acme\, Inc.,C=GB`)
	if err != nil || kind != IssuerManualAssumed || org != "Acme, Inc." {
		t.Fatalf("got (%q,%q,%v), want manual-assumed / Acme, Inc.", kind, org, err)
	}

	// Empty issuer fails closed.
	if _, _, err := ClassifyIssuer(""); err == nil {
		t.Fatal("expected error for empty issuer")
	}
}

func TestAssessReadinessParity(t *testing.T) {
	now := "2026-10-01T00:00:00Z"

	// Day-1 single ACME certificate -> insufficient-evidence with 40 issuer points and 8 renewals/yr.
	day1, err := AssessReadiness(now, "c1", []ReadinessCert{{
		ID:        "c1",
		Names:     []string{"app.contoso.com"},
		Issuer:    "CN=E6,O=Let's Encrypt,C=US",
		NotBefore: "2026-09-01T00:00:00Z",
		NotAfter:  "2026-11-30T00:00:00Z",
	}})
	if err != nil {
		t.Fatalf("day1 AssessReadiness error: %v", err)
	}
	if day1.Status != "insufficient-evidence" || day1.Score != nil || day1.Components.Issuer != 40 || day1.RenewalsObserved != 0 {
		t.Fatalf("day1=%+v", day1)
	}
	if day1.Projection.RenewalsPerYearAtFinalCap != 8 || day1.Projection.ManualRenewalsAtFinalCap {
		t.Fatalf("day1 projection=%+v, want 8/false", day1.Projection)
	}

	// Regular 60-day ACME renewals with 30-day lead -> 100 ready.
	ready, err := AssessReadiness(now, "c3", []ReadinessCert{
		{
			ID:        "c1",
			Names:     []string{"App.Contoso.com"},
			Issuer:    "CN=E6,O=Let's Encrypt,C=US",
			NotBefore: "2026-05-01T00:00:00Z",
			NotAfter:  "2026-07-30T00:00:00Z",
		},
		{
			ID:        "c2",
			Names:     []string{"app.contoso.com"},
			Issuer:    "CN=E6,O=Let's Encrypt,C=US",
			NotBefore: "2026-06-30T00:00:00Z",
			NotAfter:  "2026-09-28T00:00:00Z",
		},
		{
			ID:        "c3",
			Names:     []string{"app.contoso.com"},
			Issuer:    "CN=E6,O=Let's Encrypt,C=US",
			NotBefore: "2026-08-29T00:00:00Z",
			NotAfter:  "2026-11-27T00:00:00Z",
		},
	})
	if err != nil {
		t.Fatalf("ready AssessReadiness error: %v", err)
	}
	if ready.Status != "scored" || ready.Score == nil || *ready.Score != 100 || ready.Band == nil || *ready.Band != BandReady {
		t.Fatalf("ready=%+v, want score 100 ready", ready)
	}

	// Manual issuer with erratic cadence + gap -> not-ready.
	notReady, err := AssessReadiness(now, "m3", []ReadinessCert{
		{
			ID:        "m1",
			Names:     []string{"legacy.contoso.com"},
			Issuer:    "CN=Legacy CA,O=Contoso Corp,C=GB",
			NotBefore: "2025-10-01T00:00:00Z",
			NotAfter:  "2026-06-01T00:00:00Z",
		},
		{
			ID:        "m2",
			Names:     []string{"legacy.contoso.com"},
			Issuer:    "CN=Legacy CA,O=Contoso Corp,C=GB",
			NotBefore: "2026-06-05T00:00:00Z",
			NotAfter:  "2026-09-20T00:00:00Z",
		},
		{
			ID:        "m3",
			Names:     []string{"legacy.contoso.com"},
			Issuer:    "CN=Legacy CA,O=Contoso Corp,C=GB",
			NotBefore: "2026-09-10T00:00:00Z",
			NotAfter:  "2027-06-01T00:00:00Z",
		},
	})
	if err != nil {
		t.Fatalf("notReady AssessReadiness error: %v", err)
	}
	if notReady.Status != "scored" || notReady.Band == nil || *notReady.Band != BandNotReady || !notReady.Projection.ManualRenewalsAtFinalCap {
		t.Fatalf("notReady=%+v, want not-ready manual", notReady)
	}
}
