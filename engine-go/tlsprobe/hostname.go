// Package tlsprobe inspects TLS certificates presented by a hostname's
// resolved public IP addresses. It returns public certificate metadata only and
// never sends application data or HTTP requests.
package tlsprobe

import (
	"fmt"
	"net/netip"
	"strings"
	"unicode"
)

// maxHostnameLen is the maximum length of a normalised DNS hostname.
const maxHostnameLen = 253

var reservedSuffixes = map[string]bool{
	"localhost":   true,
	"local":       true,
	"invalid":     true,
	"test":        true,
	"example":     true,
	"internal":    true,
	"intranet":    true,
	"corp":        true,
	"lan":         true,
	"home":        true,
	"private":     true,
	"localdomain": true,
	"onion":       true,
	"alt":         true,
	"arpa":        true,
}

// NormalizeHostname lowercases and validates a public DNS hostname. It strips a
// single optional trailing dot and rejects wildcards, IP literals, ports,
// whitespace or control characters, invalid labels and reserved special-use
// suffixes.
func NormalizeHostname(raw string) (string, error) {
	return normalizeHostname(raw, false)
}

// NormalizeInternalHostname is the on-prem agent variant. It accepts
// single-label names and reserved special-use suffixes such as .internal and
// .lan because internal DNS uses them. It still rejects whitespace, control
// characters, wildcards, ports and IP literals; the resolved address allowlist
// then decides whether the address may be dialled.
func NormalizeInternalHostname(raw string) (string, error) {
	return normalizeHostname(raw, true)
}

func normalizeHostname(raw string, internal bool) (string, error) {
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("invalid hostname: whitespace or control character")
		}
	}

	name := strings.ToLower(raw)
	if strings.Contains(name, "*") {
		return "", fmt.Errorf("invalid hostname: wildcard")
	}
	if strings.Contains(name, ":") {
		return "", fmt.Errorf("invalid hostname: port or IPv6 literal")
	}
	if strings.HasSuffix(name, ".") {
		name = strings.TrimSuffix(name, ".")
		if strings.HasSuffix(name, ".") {
			return "", fmt.Errorf("invalid hostname: multiple trailing dots")
		}
	}
	if name == "" {
		return "", fmt.Errorf("invalid hostname: empty")
	}
	if len(name) > maxHostnameLen {
		return "", fmt.Errorf("invalid hostname: too long")
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", fmt.Errorf("invalid hostname: IP literal")
	}

	labels := strings.Split(name, ".")
	if len(labels) < 2 && !internal {
		return "", fmt.Errorf("invalid hostname: too few labels")
	}
	for _, label := range labels {
		if !validLabel(label) {
			return "", fmt.Errorf("invalid hostname: invalid label")
		}
	}

	tld := labels[len(labels)-1]
	if allDigits(tld) && !(internal && len(labels) == 1) {
		return "", fmt.Errorf("invalid hostname: numeric top-level domain")
	}
	if !internal && reservedSuffixes[tld] {
		return "", fmt.Errorf("invalid hostname: reserved suffix")
	}

	return name, nil
}

func validLabel(label string) bool {
	if len(label) < 1 || len(label) > 63 {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '-':
			if i == 0 || i == len(label)-1 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ValidatePort returns 443 for port 0 and accepts 1..65535 unchanged.
func ValidatePort(port int) (int, error) {
	if port == 0 {
		return 443, nil
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid port: %d", port)
	}
	return port, nil
}
