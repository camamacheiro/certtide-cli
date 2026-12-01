// Package renewal is the Go port of the shared TLS renewal-state reference
// classifier (spec/renewal.ts, design §5). It is pure: no clock, no network,
// no I/O, and no third-party modules. It must reproduce the shared JSON vectors
// in spec/vectors/tls_renewal.json.
package renewal

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// State is one of the eight renewal states. Classify returns exactly one, by
// the precedence order in Classify's documentation.
type State string

const (
	StateExpired           State = "expired"
	StateChainBroken       State = "chain-broken"
	StateHostnameMismatch  State = "hostname-mismatch"
	StatePartialDeploy     State = "partial-deploy"
	StateIssuedNotDeployed State = "issued-not-deployed"
	StateStalled           State = "stalled"
	StateRenewalDue        State = "renewal-due"
	StateHealthy           State = "healthy"
)

// Reason is the fixed reason paired with each state.
type Reason string

const (
	ReasonCertExpired           Reason = "cert-expired"
	ReasonChainInvalid          Reason = "chain-invalid"
	ReasonCertNotYetValid       Reason = "cert-not-yet-valid"
	ReasonHostnameInvalid       Reason = "hostname-invalid"
	ReasonMixedCertsAcrossIPs   Reason = "mixed-certs-across-ips"
	ReasonNewerCertNotServed    Reason = "newer-cert-not-served"
	ReasonRenewalOverdue        Reason = "renewal-overdue"
	ReasonARIWindowEnded        Reason = "ari-window-ended"
	ReasonRenewalWindowOpen     Reason = "renewal-window-open"
	ReasonARIWindowOpen         Reason = "ari-window-open"
	ReasonRenewalAwaitingDeploy Reason = "renewal-awaiting-deploy"
	ReasonBeforeRenewalWindow   Reason = "before-renewal-window"
	ReasonBeforeARIWindow       Reason = "before-ari-window"
)

// AriStatus is the ARI outcome for the timed certificate.
type AriStatus string

const (
	AriUsed      AriStatus = "used"
	AriAbsent    AriStatus = "absent"
	AriMalformed AriStatus = "malformed"
	AriMismatch  AriStatus = "mismatch"
)

// TlsCert is public certificate metadata. AKI and Serial are empty when absent.
type TlsCert struct {
	ID        string   `json:"id"`
	Names     []string `json:"names"`
	NotBefore string   `json:"notBefore"`
	NotAfter  string   `json:"notAfter"`
	AKI       string   `json:"aki,omitempty"`
	Serial    string   `json:"serial,omitempty"`
}

// ServedObservation is one resolved IP's latest probe result.
type ServedObservation struct {
	IP            string `json:"ip"`
	CertID        string `json:"certId"`
	ObservedAt    string `json:"observedAt"`
	ChainValid    bool   `json:"chainValid"`
	HostnameValid bool   `json:"hostnameValid"`
}

// IssuedCert is a certificate known from CT/ACME history, first seen at SeenAt.
type IssuedCert struct {
	CertID string `json:"certId"`
	SeenAt string `json:"seenAt"`
}

// AriInput carries the untrusted RFC 9773 renewalInfo body for a CertID.
type AriInput struct {
	CertID      string          `json:"certId"`
	RenewalInfo json.RawMessage `json:"renewalInfo"`
}

// RenewalInput describes one logical endpoint at an injected instant.
type RenewalInput struct {
	Now      string              `json:"now"`
	Hostname string              `json:"hostname"`
	Certs    []TlsCert           `json:"certs"`
	Served   []ServedObservation `json:"served"`
	Issued   []IssuedCert        `json:"issued,omitempty"`
	Ari      *AriInput           `json:"ari,omitempty"`
}

// RenewalResult is the single classified state. Capped is non-nil only when ARI
// was used and clamped to the certificate's validity.
type RenewalResult struct {
	State     State     `json:"state"`
	Reason    Reason    `json:"reason"`
	Ari       AriStatus `json:"ari"`
	CertID    string    `json:"certId"`
	DueAt     string    `json:"dueAt"`
	StalledAt string    `json:"stalledAt"`
	Capped    *bool     `json:"capped,omitempty"`
}

// RenewalPolicy tunes the lifetime-proportional timing. Renewal is due at
// remaining ≤ lifetime/RenewalDivisor and stalled at remaining ≤ lifetime/StallDivisor.
type RenewalPolicy struct {
	RenewalDivisor     int
	StallDivisor       int
	DeployGraceSeconds int
}

// DefaultRenewalPolicy is the policy the shared vectors use.
var DefaultRenewalPolicy = RenewalPolicy{RenewalDivisor: 3, StallDivisor: 6, DeployGraceSeconds: 48 * 3600}

// RenewalInfo is a parsed renewalInfo body (epoch milliseconds).
type RenewalInfo struct {
	Start          int64
	End            int64
	ExplanationURL string
}

// RenewalWindow is a capped renewal window in epoch milliseconds.
type RenewalWindow struct {
	Start int64
	End   int64
}

// DefaultAriRetry bounds AriNextPoll.
var DefaultAriRetry = struct {
	DefaultSeconds int
	MinSeconds     int
	MaxSeconds     int
}{DefaultSeconds: 6 * 3600, MinSeconds: 60, MaxSeconds: 86400}

var (
	wholeSecondUTC = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
	integerOnly    = regexp.MustCompile(`^\d+$`)
	httpURL        = regexp.MustCompile(`^https?://\S+$`)
)

// instant parses a contract timestamp (UTC, whole seconds, valid calendar date)
// into epoch milliseconds.
func instant(value, field string) (int64, error) {
	if !wholeSecondUTC.MatchString(value) {
		return 0, fmt.Errorf("invalid %s", field)
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", value)
	if err != nil {
		return 0, fmt.Errorf("invalid %s", field)
	}
	return t.UnixMilli(), nil
}

// rfc3339 parses a calendar-valid RFC 3339 timestamp (fractional seconds and
// offsets allowed) into epoch milliseconds.
func rfc3339(value string) (int64, bool) {
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return 0, false
	}
	return t.UnixMilli(), true
}

// iso formats epoch milliseconds as a whole-second UTC timestamp.
func iso(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05Z")
}

// ceilSecond rounds epoch milliseconds up to a whole second.
func ceilSecond(ms int64) int64 {
	q := ms / 1000
	if ms%1000 > 0 {
		q++
	}
	return q * 1000
}

func hexBytes(value, field string) ([]byte, error) {
	s := strings.ReplaceAll(value, ":", "")
	if s == "" || len(s)%2 != 0 {
		return nil, fmt.Errorf("invalid %s", field)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid %s", field)
	}
	return b, nil
}

// AriCertID returns the RFC 9773 §4.1 CertID: base64url(AKI keyIdentifier) "."
// base64url(DER INTEGER contents of the serial). The serial is reduced to
// minimal DER form (a 0x00 prefix when the high bit is set).
func AriCertID(aki, serial string) (string, error) {
	akiBytes, err := hexBytes(aki, "aki")
	if err != nil {
		return "", err
	}
	serialBytes, err := hexBytes(serial, "serial")
	if err != nil {
		return "", err
	}
	for len(serialBytes) > 1 && serialBytes[0] == 0 {
		serialBytes = serialBytes[1:]
	}
	if serialBytes[0] >= 0x80 {
		serialBytes = append([]byte{0}, serialBytes...)
	}
	return base64.RawURLEncoding.EncodeToString(akiBytes) + "." + base64.RawURLEncoding.EncodeToString(serialBytes), nil
}

// ParseRenewalInfo parses an RFC 9773 renewalInfo body (an object or JSON text).
// It returns nil when malformed; unknown members are ignored.
func ParseRenewalInfo(body json.RawMessage) *RenewalInfo {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err == nil {
		return parseRenewalInfoObj(obj)
	}
	var s string
	if err := json.Unmarshal(body, &s); err != nil {
		return nil
	}
	var inner map[string]any
	if err := json.Unmarshal([]byte(s), &inner); err != nil {
		return nil
	}
	return parseRenewalInfoObj(inner)
}

func parseRenewalInfoObj(obj map[string]any) *RenewalInfo {
	window, ok := obj["suggestedWindow"].(map[string]any)
	if !ok {
		return nil
	}
	startStr, ok := window["start"].(string)
	if !ok {
		return nil
	}
	endStr, ok := window["end"].(string)
	if !ok {
		return nil
	}
	start, okStart := rfc3339(startStr)
	end, okEnd := rfc3339(endStr)
	if !okStart || !okEnd || end <= start {
		return nil
	}
	info := &RenewalInfo{Start: start, End: end}
	if raw, present := obj["explanationURL"]; present {
		s, ok := raw.(string)
		if !ok || !httpURL.MatchString(s) {
			return nil
		}
		info.ExplanationURL = s
	}
	return info
}

// ChooseRenewalTime returns a uniformly random renewal instant (epoch
// milliseconds) inside the capped window. The range is [start, end) per RFC
// 9773 §4.2. rng is injected and must return a finite value in [0, 1);
// production callers must draw from a CSPRNG, never math/rand.
func ChooseRenewalTime(window RenewalWindow, rng func() float64) (int64, error) {
	if window.Start >= window.End {
		return 0, fmt.Errorf("invalid renewal window")
	}
	x := rng()
	if x != x || x < 0 || x >= 1 || x > 1e308 || x < -1e308 { // NaN / +Inf / -Inf / out of range
		return 0, fmt.Errorf("invalid rng value")
	}
	return window.Start + int64(x*float64(window.End-window.Start)), nil
}

// AriNextPoll returns the next renewalInfo poll time from a Retry-After value
// (delta-seconds or an IMF-fixdate). It defaults to 6 h and clamps to
// [1 minute, 1 day].
func AriNextPoll(retryAfter *string, now string) (string, error) {
	at, err := instant(now, "now")
	if err != nil {
		return "", err
	}
	value := ""
	if retryAfter != nil {
		value = strings.TrimSpace(*retryAfter)
	}
	delay := int64(DefaultAriRetry.DefaultSeconds)
	if integerOnly.MatchString(value) {
		if d, err := strconv.ParseInt(value, 10, 64); err == nil {
			delay = d
		} else {
			delay = int64(DefaultAriRetry.MaxSeconds)
		}
	} else if value != "" {
		if t, err := http.ParseTime(value); err == nil {
			delay = (t.UnixMilli() - at + 999) / 1000 // ceil((date - at)/1000)
		}
	}
	if delay > int64(DefaultAriRetry.MaxSeconds) {
		delay = int64(DefaultAriRetry.MaxSeconds)
	}
	if delay < int64(DefaultAriRetry.MinSeconds) {
		delay = int64(DefaultAriRetry.MinSeconds)
	}
	return iso(at + delay*1000), nil
}

func nameKey(names []string) string {
	seen := map[string]bool{}
	uniq := make([]string, 0, len(names))
	for _, n := range names {
		ln := strings.ToLower(n)
		if !seen[ln] {
			seen[ln] = true
			uniq = append(uniq, ln)
		}
	}
	sort.Strings(uniq)
	return strings.Join(uniq, "\n")
}

type certEntry struct {
	TlsCert
	start, end int64
	key        string
}

// Classify classifies one logical endpoint into exactly one renewal state, by
// precedence:
//
//	expired > chain-broken > hostname-mismatch > partial-deploy >
//	issued-not-deployed > stalled > renewal-due > healthy.
//
// Callers validate the input contract first; inconsistent input returns an error.
func Classify(input RenewalInput, policy *RenewalPolicy) (RenewalResult, error) {
	if policy == nil {
		policy = &DefaultRenewalPolicy
	}
	if policy.RenewalDivisor <= 0 || policy.StallDivisor <= 0 || policy.DeployGraceSeconds <= 0 ||
		policy.StallDivisor <= policy.RenewalDivisor {
		return RenewalResult{}, fmt.Errorf("invalid renewal policy")
	}
	now, err := instant(input.Now, "now")
	if err != nil {
		return RenewalResult{}, err
	}

	certs := make(map[string]*certEntry, len(input.Certs))
	for _, c := range input.Certs {
		if _, exists := certs[c.ID]; exists {
			return RenewalResult{}, fmt.Errorf("duplicate certificate")
		}
		start, err := instant(c.NotBefore, "notBefore")
		if err != nil {
			return RenewalResult{}, err
		}
		end, err := instant(c.NotAfter, "notAfter")
		if err != nil {
			return RenewalResult{}, err
		}
		if end <= start || len(c.Names) == 0 {
			return RenewalResult{}, fmt.Errorf("invalid certificate")
		}
		certs[c.ID] = &certEntry{TlsCert: c, start: start, end: end, key: nameKey(c.Names)}
	}
	lookup := func(id string) (*certEntry, error) {
		c, ok := certs[id]
		if !ok {
			return nil, fmt.Errorf("unknown certificate")
		}
		return c, nil
	}

	// Latest observation per IP at or before now; ties use ascending certificate ID.
	latest := make(map[string]ServedObservation)
	for _, o := range input.Served {
		if _, err := lookup(o.CertID); err != nil {
			return RenewalResult{}, err
		}
		obsAt, err := instant(o.ObservedAt, "observedAt")
		if err != nil {
			return RenewalResult{}, err
		}
		if obsAt > now {
			continue
		}
		if prev, ok := latest[o.IP]; !ok || o.ObservedAt > prev.ObservedAt ||
			(o.ObservedAt == prev.ObservedAt && o.CertID < prev.CertID) {
			latest[o.IP] = o
		}
	}
	served := make([]ServedObservation, 0, len(latest))
	for _, o := range latest {
		served = append(served, o)
	}
	if len(served) == 0 {
		return RenewalResult{}, fmt.Errorf("no endpoint observation at or before now")
	}

	seenCert := map[string]bool{}
	servedCerts := make([]*certEntry, 0, len(served))
	for _, o := range served {
		if seenCert[o.CertID] {
			continue
		}
		seenCert[o.CertID] = true
		c, _ := lookup(o.CertID)
		servedCerts = append(servedCerts, c)
	}
	sort.Slice(servedCerts, func(i, j int) bool {
		if servedCerts[i].end != servedCerts[j].end {
			return servedCerts[i].end < servedCerts[j].end
		}
		return servedCerts[i].ID < servedCerts[j].ID
	})
	primary := servedCerts[0]

	lifetimeSeconds := (primary.end - primary.start) / 1000
	policyDueAt := primary.end - (lifetimeSeconds/int64(policy.RenewalDivisor))*1000
	policyStalledAt := primary.end - (lifetimeSeconds/int64(policy.StallDivisor))*1000
	dueAt := policyDueAt
	stalledAt := policyStalledAt
	ari := AriAbsent
	capped := false
	if input.Ari != nil {
		info := ParseRenewalInfo(input.Ari.RenewalInfo)
		if info == nil {
			ari = AriMalformed
		} else if primary.AKI == "" || primary.Serial == "" {
			ari = AriMismatch
		} else if certID, err := AriCertID(primary.AKI, primary.Serial); err != nil || certID != input.Ari.CertID {
			ari = AriMismatch
		} else {
			ari = AriUsed
			windowStart := ceilSecond(info.Start)
			windowEnd := ceilSecond(info.End)
			if windowStart < policyDueAt {
				dueAt = windowStart
			}
			if windowEnd >= primary.end {
				stalledAt = policyStalledAt
			} else {
				stalledAt = windowEnd
			}
			if stalledAt < dueAt {
				stalledAt = dueAt
			}
			capped = dueAt != windowStart || stalledAt != windowEnd
		}
	}

	result := func(state State, reason Reason) RenewalResult {
		out := RenewalResult{State: state, Reason: reason, Ari: ari, CertID: primary.ID, DueAt: iso(dueAt), StalledAt: iso(stalledAt)}
		if capped {
			t := true
			out.Capped = &t
		}
		return out
	}

	for _, c := range servedCerts {
		if c.end <= now {
			return result(StateExpired, ReasonCertExpired), nil
		}
	}
	for _, o := range served {
		if !o.ChainValid {
			return result(StateChainBroken, ReasonChainInvalid), nil
		}
	}
	for _, c := range servedCerts {
		if c.start > now {
			return result(StateChainBroken, ReasonCertNotYetValid), nil
		}
	}
	for _, o := range served {
		if !o.HostnameValid {
			return result(StateHostnameMismatch, ReasonHostnameInvalid), nil
		}
	}
	if len(servedCerts) > 1 {
		return result(StatePartialDeploy, ReasonMixedCertsAcrossIPs), nil
	}

	// A renewal: same SAN set, issued after the served cert, currently valid and
	// not served anywhere.
	var newer []IssuedCert
	for _, i := range input.Issued {
		seen, err := instant(i.SeenAt, "seenAt")
		if err != nil {
			return RenewalResult{}, err
		}
		c, err := lookup(i.CertID)
		if err != nil {
			return RenewalResult{}, err
		}
		if seen <= now && c.ID != primary.ID && c.key == primary.key &&
			c.start > primary.start && c.start <= now && c.end > now {
			newer = append(newer, i)
		}
	}
	for _, i := range newer {
		seen, _ := instant(i.SeenAt, "seenAt")
		if now-seen > int64(policy.DeployGraceSeconds)*1000 {
			return result(StateIssuedNotDeployed, ReasonNewerCertNotServed), nil
		}
	}
	if len(newer) == 0 && now >= stalledAt {
		reason := ReasonRenewalOverdue
		if ari == AriUsed {
			reason = ReasonARIWindowEnded
		}
		return result(StateStalled, reason), nil
	}
	if now >= dueAt {
		reason := ReasonRenewalWindowOpen
		if len(newer) > 0 {
			reason = ReasonRenewalAwaitingDeploy
		} else if ari == AriUsed {
			reason = ReasonARIWindowOpen
		}
		return result(StateRenewalDue, reason), nil
	}
	reason := ReasonBeforeRenewalWindow
	if ari == AriUsed {
		reason = ReasonBeforeARIWindow
	}
	return result(StateHealthy, reason), nil
}
