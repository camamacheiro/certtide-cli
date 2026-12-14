package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode"
)

var ansiEscapePattern = regexp.MustCompile(`\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)

// SanitizeCell strips ANSI terminal escape sequences, control characters, and
// Unicode format/bidi control runes so untrusted certificate metadata cannot
// forge terminal output.
func SanitizeCell(value string) string {
	cleaned := ansiEscapePattern.ReplaceAllString(value, "")
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// WriteJSON encodes report as deterministic indented JSON.
func WriteJSON(w io.Writer, report Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

// WriteTable formats report as a sanitized aligned table followed by a summary line.
func WriteTable(w io.Writer, report Report) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "TARGET\tSTATE\tDAYS\tTERM\tIPS\tCT\tREADINESS\t47D/YR\tISSUER"); err != nil {
		return err
	}
	for _, r := range report.Results {
		targetCell := SanitizeCell(r.Target)
		ctCell := SanitizeCell(r.CTStatus)
		if r.CTProvider != "" {
			ctCell = SanitizeCell(r.CTStatus + ":" + r.CTProvider)
		}
		if r.Status == "error" {
			errCell := SanitizeCell(r.Error)
			if errCell == "" {
				errCell = "error"
			}
			if _, err := fmt.Fprintf(tw, "%s\terror\t-\t%s\t-\t%s\t-\t-\t-\n", targetCell, errCell, ctCell); err != nil {
				return err
			}
			continue
		}

		daysCell := "-"
		termCell := "-"
		if r.Term != nil {
			daysCell = strconv.Itoa(r.Term.DaysRemaining)
			termCell = fmt.Sprintf("%dd (%s)", r.Term.TermDays, SanitizeCell(r.Term.Verdict))
		}
		readinessCell := "-"
		cadenceCell := "-"
		issuerCell := "-"
		if r.Readiness != nil {
			if r.Readiness.Score != nil && r.Readiness.Band != nil {
				readinessCell = fmt.Sprintf("%d (%s)", *r.Readiness.Score, SanitizeCell(string(*r.Readiness.Band)))
			} else {
				readinessCell = fmt.Sprintf("insufficient (%s)", SanitizeCell(string(r.Readiness.IssuerKind)))
			}
			mode := "acme"
			if r.Readiness.Projection.ManualRenewalsAtFinalCap {
				mode = "manual"
			}
			cadenceCell = fmt.Sprintf("%d (%s)", r.Readiness.Projection.RenewalsPerYearAtFinalCap, mode)
			if r.Readiness.IssuerOrganization != "" {
				issuerCell = SanitizeCell(r.Readiness.IssuerOrganization)
			}
		}
		if issuerCell == "-" && r.Issuer != "" {
			issuerCell = truncateRunes(SanitizeCell(r.Issuer), 42)
		}

		stateCell := SanitizeCell(r.State)
		ipsCell := strconv.Itoa(r.ObservedIPs)
		if r.FailedIPs > 0 || r.Status == "partial" {
			stateCell = stateCell + " (partial)"
			if r.FailedIPs > 0 {
				ipsCell = fmt.Sprintf("%d/%d (%d err)", r.ObservedIPs, r.ObservedIPs+r.FailedIPs, r.FailedIPs)
			}
		}

		if _, err := fmt.Fprintf(
			tw,
			"%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			targetCell,
			stateCell,
			daysCell,
			termCell,
			ipsCell,
			ctCell,
			readinessCell,
			cadenceCell,
			issuerCell,
		); err != nil {
			return err
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(
		w,
		"Summary: %d target(s) (%d critical, %d warning, %d info, %d ok)\n",
		report.Summary.Total,
		report.Summary.Critical,
		report.Summary.Warning,
		report.Summary.Info,
		report.Summary.OK,
	)
	return err
}

func truncateRunes(s string, maxLen int) string {
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-3]) + "..."
}
