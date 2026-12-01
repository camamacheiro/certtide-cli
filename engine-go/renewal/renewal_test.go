package renewal

import (
	"encoding/json"
	"testing"
	"time"
)

func epochMs(t *testing.T, s string) int64 {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return parsed.UnixMilli()
}

func TestAriCertID(t *testing.T) {
	cases := []struct {
		aki, serial, want string
	}{
		{"00:01", "01", "AAE.AQ"},
		{"0102", "80", "AQI.AIA"},
		{"00", "01", "AA.AQ"},
	}
	for _, c := range cases {
		got, err := AriCertID(c.aki, c.serial)
		if err != nil {
			t.Fatalf("AriCertID(%q, %q): %v", c.aki, c.serial, err)
		}
		if got != c.want {
			t.Errorf("AriCertID(%q, %q) = %q, want %q", c.aki, c.serial, got, c.want)
		}
	}
	if _, err := AriCertID("0g", "01"); err == nil {
		t.Error("AriCertID accepted non-hex aki")
	}
}

func TestParseRenewalInfo(t *testing.T) {
	start := epochMs(t, "2026-11-28T00:00:00Z")
	end := epochMs(t, "2026-12-05T00:00:00Z")

	obj := json.RawMessage(`{"suggestedWindow":{"start":"2026-11-28T00:00:00Z","end":"2026-12-05T00:00:00Z"}}`)
	info := ParseRenewalInfo(obj)
	if info == nil || info.Start != start || info.End != end {
		t.Errorf("ParseRenewalInfo(object) = %+v, want start=%d end=%d", info, start, end)
	}

	text := json.RawMessage(`"{\"suggestedWindow\":{\"start\":\"2026-11-28T00:00:00Z\",\"end\":\"2026-12-05T00:00:00Z\"}}"`)
	if info := ParseRenewalInfo(text); info == nil || info.Start != start || info.End != end {
		t.Errorf("ParseRenewalInfo(string) = %+v, want start=%d end=%d", info, start, end)
	}

	withURL := json.RawMessage(`{"suggestedWindow":{"start":"2026-11-28T00:00:00Z","end":"2026-12-05T00:00:00Z"},"explanationURL":"https://example.com/renew"}`)
	if info := ParseRenewalInfo(withURL); info == nil || info.ExplanationURL != "https://example.com/renew" {
		t.Errorf("ParseRenewalInfo(explanationURL) = %+v", info)
	}

	badURL := json.RawMessage(`{"suggestedWindow":{"start":"2026-11-28T00:00:00Z","end":"2026-12-05T00:00:00Z"},"explanationURL":"not-a-url"}`)
	if info := ParseRenewalInfo(badURL); info != nil {
		t.Errorf("ParseRenewalInfo(bad explanationURL) = %+v, want nil", info)
	}

	inverted := json.RawMessage(`{"suggestedWindow":{"start":"2026-12-05T00:00:00Z","end":"2026-11-28T00:00:00Z"}}`)
	if info := ParseRenewalInfo(inverted); info != nil {
		t.Errorf("ParseRenewalInfo(inverted) = %+v, want nil", info)
	}

	if info := ParseRenewalInfo(json.RawMessage(`"{}"`)); info != nil {
		t.Errorf("ParseRenewalInfo(no window) = %+v, want nil", info)
	}
}

func TestChooseRenewalTime(t *testing.T) {
	win := RenewalWindow{Start: 1000, End: 2000}
	got, err := ChooseRenewalTime(win, func() float64 { return 0 })
	if err != nil || got != 1000 {
		t.Errorf("ChooseRenewalTime(rng=0) = %d, %v; want 1000", got, err)
	}
	got, err = ChooseRenewalTime(win, func() float64 { return 0.5 })
	if err != nil || got != 1500 {
		t.Errorf("ChooseRenewalTime(rng=0.5) = %d, %v; want 1500", got, err)
	}
	got, err = ChooseRenewalTime(win, func() float64 { return 0.999 })
	if err != nil || got != 1999 {
		t.Errorf("ChooseRenewalTime(rng=0.999) = %d, %v; want 1999", got, err)
	}
	if _, err := ChooseRenewalTime(RenewalWindow{1000, 1000}, func() float64 { return 0 }); err == nil {
		t.Error("ChooseRenewalTime accepted inverted window")
	}
	if _, err := ChooseRenewalTime(win, func() float64 { return 1 }); err == nil {
		t.Error("ChooseRenewalTime accepted rng=1")
	}
	if _, err := ChooseRenewalTime(win, func() float64 { return -0.1 }); err == nil {
		t.Error("ChooseRenewalTime accepted rng<0")
	}
}

func TestAriNextPoll(t *testing.T) {
	now := "2026-01-01T00:00:00Z"
	str := func(s string) *string { return &s }

	cases := []struct {
		retry *string
		want  string
	}{
		{nil, "2026-01-01T06:00:00Z"}, // default 6 h
		{str("3600"), "2026-01-01T01:00:00Z"},
		{str("10"), "2026-01-01T00:01:00Z"},    // clamped to 1 min
		{str("90000"), "2026-01-02T00:00:00Z"}, // clamped to 1 day
		{str("Mon, 01 Jan 2026 12:00:00 GMT"), "2026-01-01T12:00:00Z"},
	}
	for _, c := range cases {
		got, err := AriNextPoll(c.retry, now)
		if err != nil {
			t.Fatalf("AriNextPoll(%v): %v", c.retry, err)
		}
		if got != c.want {
			t.Errorf("AriNextPoll(%v) = %q, want %q", c.retry, got, c.want)
		}
	}
}
