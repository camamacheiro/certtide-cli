package tlsprobe

import (
	"strings"
	"testing"
)

func TestNormalizeHostnameRejects(t *testing.T) {
	longLabel := strings.Repeat("a", 64) + ".example.com"
	tooLong := strings.Join([]string{
		strings.Repeat("a", 63),
		strings.Repeat("b", 63),
		strings.Repeat("c", 63),
		strings.Repeat("d", 63),
	}, ".")

	tests := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"single dot", "."},
		{"double dot only", ".."},
		{"multiple trailing dots", "example.com.."},
		{"leading dot", ".example.com"},
		{"empty label", "app..example.com"},
		{"too long", tooLong},
		{"label too long", longLabel},
		{"leading space", " example.com"},
		{"trailing space", "example.com "},
		{"internal space", "app example.com"},
		{"tab", "app\texample.com"},
		{"carriage return", "app\rexample.com"},
		{"line feed", "app\nexample.com"},
		{"unicode space", "\u00a0example.com"},
		{"control character", "\x00example.com"},
		{"wildcard", "*"},
		{"wildcard subdomain", "*.example.com"},
		{"wildcard middle", "a.*.example.com"},
		{"ipv4 literal", "192.0.2.1"},
		{"ipv4 literal loopback", "127.0.0.1"},
		{"ipv6 literal", "::1"},
		{"ipv6 bracketed", "[::1]"},
		{"ipv6 mapped", "::ffff:192.0.2.1"},
		{"ipv6 zone", "fe80::1%eth0"},
		{"host with port", "app.example.com:443"},
		{"numeric tld", "app.example.123"},
		{"single label", "localhost"},
		{"bare tld", "com"},
		{"leading hyphen", "-app.example.com"},
		{"trailing hyphen", "app-.example.com"},
		{"underscore", "under_score.example.com"},
		{"non-ascii", "ex\u00e4mple.com"},
		{"reserved localhost", "host.localhost"},
		{"reserved local", "host.local"},
		{"reserved invalid", "host.invalid"},
		{"reserved test", "host.test"},
		{"reserved example", "host.example"},
		{"reserved internal", "host.internal"},
		{"reserved intranet", "host.intranet"},
		{"reserved corp", "host.corp"},
		{"reserved lan", "host.lan"},
		{"reserved home", "host.home"},
		{"reserved private", "host.private"},
		{"reserved localdomain", "host.localdomain"},
		{"reserved onion", "host.onion"},
		{"reserved alt", "host.alt"},
		{"reserved arpa", "host.arpa"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeHostname(tt.in)
			if err == nil {
				t.Fatalf("NormalizeHostname(%q) = %q, want error", tt.in, got)
			}
			if got != "" {
				t.Fatalf("NormalizeHostname(%q) returned non-empty %q on error", tt.in, got)
			}
		})
	}
}

func TestNormalizeHostnameAccepts(t *testing.T) {
	maxLength := strings.Join([]string{
		strings.Repeat("a", 63),
		strings.Repeat("b", 63),
		strings.Repeat("c", 63),
		strings.Repeat("d", 61),
	}, ".")

	tests := []struct {
		name string
		in   string
		want string
	}{
		{"lowercases", "Example.COM", "example.com"},
		{"single trailing dot", "Example.COM.", "example.com"},
		{"subdomain", "app.example.com", "app.example.com"},
		{"hyphenated label", "my-app.lb.example.com", "my-app.lb.example.com"},
		{"digits in label", "app2.example.com", "app2.example.com"},
		{"numeric non-tld label", "1.2.3.example.com", "1.2.3.example.com"},
		{"max length", maxLength, maxLength},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeHostname(tt.in)
			if err != nil {
				t.Fatalf("NormalizeHostname(%q) error: %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("NormalizeHostname(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestValidatePort(t *testing.T) {
	tests := []struct {
		name    string
		in      int
		want    int
		wantErr bool
	}{
		{"zero means default", 0, 443, false},
		{"lowest valid", 1, 1, false},
		{"https", 443, 443, false},
		{"alternate", 8443, 8443, false},
		{"highest valid", 65535, 65535, false},
		{"negative", -1, 0, true},
		{"above range", 65536, 0, true},
		{"far above range", 100000, 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ValidatePort(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ValidatePort(%d) = %d, want error", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidatePort(%d) error: %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("ValidatePort(%d) = %d, want %d", tt.in, got, tt.want)
			}
		})
	}
}

func TestNormalizeHostnameStillRejectsInternalNames(t *testing.T) {
	for _, raw := range []string{"intranet", "app.internal", "db.corp", "printer.lan"} {
		if _, err := NormalizeHostname(raw); err == nil {
			t.Errorf("NormalizeHostname(%q) = nil, want a rejection for the public mode", raw)
		}
	}
}

func TestNormalizeInternalHostname(t *testing.T) {
	for _, raw := range []string{"intranet", "app.internal", "db.corp", "printer.lan", "srv-01", "srv-01.corp.example"} {
		got, err := NormalizeInternalHostname(raw)
		if err != nil {
			t.Fatalf("NormalizeInternalHostname(%q): %v", raw, err)
		}
		if got != raw {
			t.Errorf("NormalizeInternalHostname(%q) = %q, want the lowercased name", raw, got)
		}
	}
	for _, raw := range []string{"", " ", "app..internal", "app internal", "*.internal", "app.internal:443", "10.0.0.1", "-srv.corp", "srv-.corp", "srv.corp.."} {
		if _, err := NormalizeInternalHostname(raw); err == nil {
			t.Errorf("NormalizeInternalHostname(%q) = nil, want a rejection", raw)
		}
	}
}
