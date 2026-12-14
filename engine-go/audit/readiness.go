// Package audit provides offline TLS renewal, CT issuance correlation, and
// 47-day CA/B Forum readiness auditing for the CertTide CLI.
package audit

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// BaselineMaxValidityDays is the maximum certificate lifetime before the
	// first SC-081v3 step-down milestone.
	BaselineMaxValidityDays = 398
	// MinObservedRenewals is the minimum number of renewals needed to score cadence
	// and lead time.
	MinObservedRenewals = 2
	leadFullDays        = 14
	daySeconds          = 86400
	maxIssuerLength     = 1024
)

var (
	issuerWeight   = 40
	cadenceWeight  = 30
	leadTimeWeight = 30
	readyBandMin   = 80
	atRiskBandMin  = 50
	regularCV      = 0.1
	erraticCV      = 0.5
)

// ValidityMilestone marks a CA/B Forum SC-081v3 maximum TLS validity transition.
type ValidityMilestone struct {
	From            string `json:"from"`
	MaxValidityDays int    `json:"maxValidityDays"`
}

// ValidityMilestones lists the SC-081v3 step-downs in chronological order.
var ValidityMilestones = []ValidityMilestone{
	{From: "2026-03-15", MaxValidityDays: 200},
	{From: "2027-03-15", MaxValidityDays: 100},
	{From: "2029-03-15", MaxValidityDays: 47},
}

// ACMEIssuerOrganizations lists exact O= issuer names treated as automated ACME CAs.
var ACMEIssuerOrganizations = []string{"Let's Encrypt"}

// IssuerKind classifies whether renewals appear ACME-automated or manual.
type IssuerKind string

const (
	IssuerACME          IssuerKind = "acme"
	IssuerManualAssumed IssuerKind = "manual-assumed"
)

// ReadinessBand classifies overall 47-day readiness score bands.
type ReadinessBand string

const (
	BandReady    ReadinessBand = "ready"
	BandAtRisk   ReadinessBand = "at-risk"
	BandNotReady ReadinessBand = "not-ready"
)

// TermAssessment checks one certificate's validity term against the CA/B Forum
// limit in force when it was issued.
type TermAssessment struct {
	DaysRemaining  int                `json:"daysRemaining"`
	TermDays       int                `json:"termDays"`
	Expired        bool               `json:"expired"`
	CapAtIssueDays int                `json:"capAtIssueDays"`
	CapInForceDays int                `json:"capInForceDays"`
	Verdict        string             `json:"verdict"`
	NextMilestone  *ValidityMilestone `json:"nextMilestone,omitempty"`
}

// ReadinessCert is the certificate metadata needed to score readiness.
type ReadinessCert struct {
	ID        string   `json:"id"`
	Names     []string `json:"names"`
	Issuer    string   `json:"issuer"`
	NotBefore string   `json:"notBefore"`
	NotAfter  string   `json:"notAfter"`
}

// ReadinessComponents breaks down the additive 0..100 readiness score.
type ReadinessComponents struct {
	Issuer   int  `json:"issuer"`
	Cadence  *int `json:"cadence"`
	LeadTime *int `json:"leadTime"`
}

// ReadinessProjection summarizes annual renewal counts now and at future caps.
type ReadinessProjection struct {
	CurrentMaxValidityDays    int  `json:"currentMaxValidityDays"`
	RenewalsPerYearNow        int  `json:"renewalsPerYearNow"`
	RenewalsPerYearAt100d     int  `json:"renewalsPerYearAt100d"`
	RenewalsPerYearAtFinalCap int  `json:"renewalsPerYearAtFinalCap"`
	ManualRenewalsAtFinalCap  bool `json:"manualRenewalsAtFinalCap"`
}

// ReadinessResult is the Day-1 and multi-renewal 47-day readiness output.
type ReadinessResult struct {
	Status             string              `json:"status"`
	Score              *int                `json:"score"`
	Band               *ReadinessBand      `json:"band"`
	IssuerKind         IssuerKind          `json:"issuerKind"`
	IssuerOrganization string              `json:"issuerOrganization,omitempty"`
	RenewalsObserved   int                 `json:"renewalsObserved"`
	Components         ReadinessComponents `json:"components"`
	Reasons            []string            `json:"reasons"`
	Projection         ReadinessProjection `json:"projection"`
}

var (
	wholeSecondPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
	isoDatePattern     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

func parseWholeUTC(value, field string) (int64, error) {
	if !wholeSecondPattern.MatchString(value) {
		return 0, fmt.Errorf("invalid %s", field)
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", value)
	if err != nil {
		return 0, fmt.Errorf("invalid %s", field)
	}
	return t.Unix(), nil
}

// MaxValidityOn returns the CA/B Forum maximum certificate validity in force on
// a YYYY-MM-DD (or RFC3339 prefix) UTC date.
func MaxValidityOn(date string) (int, error) {
	if len(date) < 10 {
		return 0, fmt.Errorf("invalid date")
	}
	day := date[:10]
	if !isoDatePattern.MatchString(day) {
		return 0, fmt.Errorf("invalid date")
	}
	capDays := BaselineMaxValidityDays
	for _, milestone := range ValidityMilestones {
		if milestone.From <= day {
			capDays = milestone.MaxValidityDays
		}
	}
	return capDays, nil
}

// AssessTerm evaluates a certificate's lifetime against the CA/B Forum cap in
// effect on its issuance date.
func AssessTerm(now, notBefore, notAfter string) (TermAssessment, error) {
	nowSec, err := parseWholeUTC(now, "now")
	if err != nil {
		return TermAssessment{}, err
	}
	startSec, err := parseWholeUTC(notBefore, "notBefore")
	if err != nil {
		return TermAssessment{}, err
	}
	endSec, err := parseWholeUTC(notAfter, "notAfter")
	if err != nil {
		return TermAssessment{}, err
	}
	if endSec <= startSec {
		return TermAssessment{}, fmt.Errorf("invalid certificate dates")
	}

	capAtIssue, err := MaxValidityOn(notBefore)
	if err != nil {
		return TermAssessment{}, err
	}
	capInForce, err := MaxValidityOn(now)
	if err != nil {
		return TermAssessment{}, err
	}

	termDays := int(math.Round(float64(endSec-startSec) / float64(daySeconds)))
	diffSec := endSec - nowSec
	var daysRemaining int
	if diffSec >= 0 {
		daysRemaining = int((diffSec + daySeconds - 1) / daySeconds)
	} else {
		daysRemaining = int(diffSec / daySeconds)
	}

	verdict := "within-cap"
	if (endSec - startSec) > int64(capAtIssue)*daySeconds {
		verdict = "over-cap"
	}

	today := now[:10]
	var next *ValidityMilestone
	for _, m := range ValidityMilestones {
		if m.From > today {
			copyM := m
			next = &copyM
			break
		}
	}

	return TermAssessment{
		DaysRemaining:  daysRemaining,
		TermDays:       termDays,
		Expired:        endSec <= nowSec,
		CapAtIssueDays: capAtIssue,
		CapInForceDays: capInForce,
		Verdict:        verdict,
		NextMilestone:  next,
	}, nil
}

// IssuerOrganizations extracts O= attribute values from a DN string while
// honoring backslash escapes.
func IssuerOrganizations(issuer string) []string {
	var values []string
	var part strings.Builder
	flush := func() {
		segment := part.String()
		part.Reset()
		at := strings.IndexByte(segment, '=')
		if at > 0 && strings.TrimSpace(segment[:at]) == "O" {
			values = append(values, strings.TrimSpace(segment[at+1:]))
		}
	}
	for i := 0; i < len(issuer); i++ {
		c := issuer[i]
		if c == '\\' && i+1 < len(issuer) {
			i++
			part.WriteByte(issuer[i])
			continue
		}
		if c == ',' || c == '+' {
			flush()
			continue
		}
		part.WriteByte(c)
	}
	flush()
	return values
}

// ClassifyIssuer marks an issuer as automated ACME only when its DN specifies
// a single O= organization on ACMEIssuerOrganizations.
func ClassifyIssuer(issuer string) (IssuerKind, string, error) {
	if issuer == "" || len(issuer) > maxIssuerLength {
		return "", "", fmt.Errorf("invalid certificate issuer")
	}
	orgs := IssuerOrganizations(issuer)
	org := ""
	if len(orgs) == 1 {
		org = orgs[0]
	}
	if org != "" {
		for _, allowed := range ACMEIssuerOrganizations {
			if org == allowed {
				return IssuerACME, org, nil
			}
		}
	}
	return IssuerManualAssumed, org, nil
}

// ProjectRenewals calculates annual renewal cadence under the current validity
// cap, the 100-day cap, and the final 47-day cap.
func ProjectRenewals(now string, kind IssuerKind) (ReadinessProjection, error) {
	if _, err := parseWholeUTC(now, "now"); err != nil {
		return ReadinessProjection{}, err
	}
	capNow, err := MaxValidityOn(now)
	if err != nil {
		return ReadinessProjection{}, err
	}
	finalCap := ValidityMilestones[len(ValidityMilestones)-1].MaxValidityDays
	return ReadinessProjection{
		CurrentMaxValidityDays:    capNow,
		RenewalsPerYearNow:        (365 + capNow - 1) / capNow,
		RenewalsPerYearAt100d:     (365 + 100 - 1) / 100,
		RenewalsPerYearAtFinalCap: (365 + finalCap - 1) / finalCap,
		ManualRenewalsAtFinalCap:  kind == IssuerManualAssumed,
	}, nil
}

func canonicalSANKey(names []string) string {
	seen := make(map[string]struct{}, len(names))
	uniq := make([]string, 0, len(names))
	for _, n := range names {
		ln := strings.ToLower(n)
		if _, ok := seen[ln]; !ok {
			seen[ln] = struct{}{}
			uniq = append(uniq, ln)
		}
	}
	sort.Strings(uniq)
	return strings.Join(uniq, "\n")
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// AssessReadiness scores one logical endpoint across its current certificate
// and matching SAN history.
func AssessReadiness(now, currentCertID string, certs []ReadinessCert) (ReadinessResult, error) {
	nowSec, err := parseWholeUTC(now, "now")
	if err != nil {
		return ReadinessResult{}, err
	}
	if len(certs) == 0 {
		return ReadinessResult{}, fmt.Errorf("invalid certificate history")
	}

	type parsedCert struct {
		id, key, issuer string
		start, end      int64
	}
	seen := make(map[string]struct{}, len(certs))
	history := make([]parsedCert, 0, len(certs))
	var current *parsedCert
	for _, c := range certs {
		if c.ID == "" || len(c.Names) == 0 {
			return ReadinessResult{}, fmt.Errorf("invalid certificate")
		}
		if _, dup := seen[c.ID]; dup {
			return ReadinessResult{}, fmt.Errorf("duplicate certificate")
		}
		seen[c.ID] = struct{}{}
		for _, n := range c.Names {
			if n == "" {
				return ReadinessResult{}, fmt.Errorf("invalid certificate")
			}
		}
		start, err := parseWholeUTC(c.NotBefore, "notBefore")
		if err != nil {
			return ReadinessResult{}, err
		}
		end, err := parseWholeUTC(c.NotAfter, "notAfter")
		if err != nil {
			return ReadinessResult{}, err
		}
		if end <= start || start > nowSec {
			return ReadinessResult{}, fmt.Errorf("invalid certificate")
		}
		if _, _, err := ClassifyIssuer(c.Issuer); err != nil {
			return ReadinessResult{}, err
		}
		entry := parsedCert{
			id:     c.ID,
			key:    canonicalSANKey(c.Names),
			issuer: c.Issuer,
			start:  start,
			end:    end,
		}
		history = append(history, entry)
		if c.ID == currentCertID {
			copyEntry := entry
			current = &copyEntry
		}
	}
	if current == nil {
		return ReadinessResult{}, fmt.Errorf("unknown current certificate")
	}
	for _, h := range history {
		if h.key != current.key {
			return ReadinessResult{}, fmt.Errorf("inconsistent certificate history")
		}
	}

	kind, org, err := ClassifyIssuer(current.issuer)
	if err != nil {
		return ReadinessResult{}, err
	}
	projection, err := ProjectRenewals(now, kind)
	if err != nil {
		return ReadinessResult{}, err
	}

	issuerPoints := 0
	issuerReason := "issuer-manual-assumed"
	if kind == IssuerACME {
		issuerPoints = issuerWeight
		issuerReason = "issuer-acme"
	}

	sort.Slice(history, func(i, j int) bool {
		if history[i].start != history[j].start {
			return history[i].start < history[j].start
		}
		return history[i].id < history[j].id
	})

	renewalsObserved := len(history) - 1
	if renewalsObserved < MinObservedRenewals {
		return ReadinessResult{
			Status:             "insufficient-evidence",
			Score:              nil,
			Band:               nil,
			IssuerKind:         kind,
			IssuerOrganization: org,
			RenewalsObserved:   renewalsObserved,
			Components:         ReadinessComponents{Issuer: issuerPoints, Cadence: nil, LeadTime: nil},
			Reasons:            []string{issuerReason, "insufficient-renewals"},
			Projection:         projection,
		}, nil
	}

	intervals := make([]float64, 0, len(history)-1)
	leads := make([]float64, 0, len(history)-1)
	var sumInterval float64
	minLead := math.Inf(1)
	for i := 1; i < len(history); i++ {
		iv := float64(history[i].start - history[i-1].start)
		ld := float64(history[i-1].end - history[i].start)
		intervals = append(intervals, iv)
		leads = append(leads, ld)
		sumInterval += iv
		if ld < minLead {
			minLead = ld
		}
	}
	mean := sumInterval / float64(len(intervals))
	var variance float64
	for _, iv := range intervals {
		d := iv - mean
		variance += d * d
	}
	variance /= float64(len(intervals))
	cv := math.Inf(1)
	if mean > 0 {
		cv = math.Sqrt(variance) / mean
	}

	cadencePoints := int(math.Round(float64(cadenceWeight) * clamp01((erraticCV-cv)/(erraticCV-regularCV))))
	cadenceReason := "cadence-erratic"
	if cv <= regularCV {
		cadenceReason = "cadence-regular"
	} else if cv < erraticCV {
		cadenceReason = "cadence-irregular"
	}

	minLeadDays := minLead / float64(daySeconds)
	leadPoints := int(math.Round(float64(leadTimeWeight) * clamp01(minLeadDays/float64(leadFullDays))))
	leadReason := "lead-sufficient"
	if minLeadDays <= 0 {
		leadReason = "lead-gap"
	} else if minLeadDays < float64(leadFullDays) {
		leadReason = "lead-short"
	}

	score := issuerPoints + cadencePoints + leadPoints
	band := BandNotReady
	if score >= readyBandMin {
		band = BandReady
	} else if score >= atRiskBandMin {
		band = BandAtRisk
	}

	return ReadinessResult{
		Status:             "scored",
		Score:              &score,
		Band:               &band,
		IssuerKind:         kind,
		IssuerOrganization: org,
		RenewalsObserved:   renewalsObserved,
		Components: ReadinessComponents{
			Issuer:   issuerPoints,
			Cadence:  &cadencePoints,
			LeadTime: &leadPoints,
		},
		Reasons:    []string{issuerReason, cadenceReason, leadReason},
		Projection: projection,
	}, nil
}
