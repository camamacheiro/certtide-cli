package tlsprobe

import (
	"net/netip"
	"testing"
)

func TestIsPublicIPRejectsInvalid(t *testing.T) {
	if IsPublicIP(netip.Addr{}) {
		t.Fatal("IsPublicIP(invalid) = true, want false")
	}
}

func TestIsPublicIPRejectsZoned(t *testing.T) {
	for _, raw := range []string{
		"fe80::1%eth0",
		"fd00::1%eth0",
		"2001:db8::1%eth0",
		"2606:4700:4700::1111%eth0",
	} {
		addr := netip.MustParseAddr(raw)
		if IsPublicIP(addr) {
			t.Fatalf("IsPublicIP(%q) = true, want false for zoned address", raw)
		}
	}
}

func TestIsPublicIP(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		// IPv4 special-use ranges, including boundaries just inside.
		{"0.0.0.0", false},
		{"0.255.255.255", false},
		{"10.0.0.0", false},
		{"10.255.255.255", false},
		{"100.64.0.0", false},
		{"100.127.255.255", false},
		{"127.0.0.0", false},
		{"127.0.0.1", false},
		{"127.255.255.255", false},
		{"169.254.0.0", false},
		{"169.254.169.254", false},
		{"169.254.255.255", false},
		{"172.16.0.0", false},
		{"172.31.255.255", false},
		{"192.0.0.0", false},
		{"192.0.0.255", false},
		{"192.0.2.0", false},
		{"192.0.2.1", false},
		{"192.0.2.255", false},
		{"192.88.99.0", false},
		{"192.88.99.255", false},
		{"192.168.0.0", false},
		{"192.168.1.1", false},
		{"192.168.255.255", false},
		{"198.18.0.0", false},
		{"198.19.255.255", false},
		{"198.51.100.0", false},
		{"198.51.100.255", false},
		{"203.0.113.0", false},
		{"203.0.113.255", false},
		{"224.0.0.0", false},
		{"239.255.255.255", false},
		{"240.0.0.0", false},
		{"255.255.255.254", false},
		{"255.255.255.255", false},

		// IPv4 neighbours just outside each blocked prefix.
		{"1.0.0.0", true},
		{"11.0.0.0", true},
		{"100.63.255.255", true},
		{"100.128.0.0", true},
		{"128.0.0.0", true},
		{"169.255.0.0", true},
		{"172.32.0.0", true},
		{"192.0.1.0", true},
		{"192.0.3.0", true},
		{"192.88.100.0", true},
		{"192.169.0.0", true},
		{"198.20.0.0", true},
		{"198.51.101.0", true},
		{"203.0.114.0", true},
		{"223.255.255.255", true},

		// IPv6 special-use ranges.
		{"::", false},
		{"::1", false},
		{"::2", false},
		{"::ffff:0:0", false},
		{"64:ff9b::1", false},
		{"64:ff9b::192.0.2.1", false},
		{"64:ff9b:1::1", false},
		{"100::1", false},
		{"2001::1", false},
		{"2001:2::1", false},
		{"2001:db8::1", false},
		{"2002::1", false},
		{"2002:c000:0201::1", false},
		{"fc00::1", false},
		{"fd00::1", false},
		{"fd00:ec2::254", false},
		{"fe80::1", false},
		{"fea0::1", false},
		{"fec0::1", false},
		{"feff::1", false},
		{"ff00::1", false},
		{"ffff::1", false},

		// IPv6 neighbours just outside blocked prefixes.
		{"::1:0:0", true},
		{"64:ff9c::1", true},
		{"100:0:0:1::1", true},
		{"2001:1::1", true},
		{"2001:3::1", true},
		{"2001:db9::1", true},
		{"fe00::1", true},

		// IPv4-mapped forms are unmapped and classified as IPv4.
		{"::ffff:127.0.0.1", false},
		{"::ffff:10.0.0.1", false},
		{"::ffff:169.254.169.254", false},
		{"::ffff:100.64.0.1", false},
		{"::ffff:192.168.1.1", false},
		{"::ffff:192.0.2.1", false},
		{"::ffff:1.1.1.1", true},
		{"::ffff:8.8.8.8", true},

		// Clearly public documentation and well-known resolver addresses.
		{"1.1.1.1", true},
		{"8.8.8.8", true},
		{"9.9.9.9", true},
		{"2606:4700:4700::1111", true},
		{"2001:4860:4860::8888", true},
	}

	for _, tt := range tests {
		addr := netip.MustParseAddr(tt.addr)
		if got := IsPublicIP(addr); got != tt.want {
			t.Errorf("IsPublicIP(%q) = %v, want %v", tt.addr, got, tt.want)
		}
	}
}

func TestIsInternalIP(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"10.0.0.0", true}, {"10.255.255.255", true},
		{"172.16.0.0", true}, {"172.31.255.255", true},
		{"192.168.0.0", true}, {"192.168.255.255", true},
		{"fd00::1", true}, {"fc00::1", true}, {"fdff:ffff::1", true},
		{"172.32.0.0", false}, {"11.0.0.0", false}, {"192.169.0.0", false},
		{"127.0.0.1", false}, {"169.254.169.254", false}, {"100.64.0.1", false},
		{"0.0.0.0", false}, {"::", false}, {"::1", false}, {"fe80::1", false},
		{"224.0.0.1", false}, {"192.0.2.1", false}, {"2001:db8::1", false},
		{"1.1.1.1", false}, {"2606:4700:4700::1111", false},
		{"::ffff:10.0.0.1", true}, {"::ffff:169.254.169.254", false},
	}
	for _, tt := range tests {
		if got := IsInternalIP(netip.MustParseAddr(tt.addr)); got != tt.want {
			t.Errorf("IsInternalIP(%q) = %v, want %v", tt.addr, got, tt.want)
		}
	}
	if IsInternalIP(netip.Addr{}) {
		t.Error("IsInternalIP(invalid) = true, want false")
	}
	if IsInternalIP(netip.MustParseAddr("fd00::1%eth0")) {
		t.Error("IsInternalIP(zoned) = true, want false")
	}
}

func TestIsDialable(t *testing.T) {
	tests := []struct {
		addr         string
		allowPrivate bool
		want         bool
	}{
		{"1.1.1.1", false, true}, {"1.1.1.1", true, true},
		{"10.0.0.5", false, false}, {"10.0.0.5", true, true},
		{"fd00::5", false, false}, {"fd00::5", true, true},
		{"127.0.0.1", true, false}, {"169.254.169.254", true, false},
		{"fe80::1", true, false}, {"100.64.0.1", true, false},
		{"0.0.0.0", true, false}, {"::", true, false},
		{"192.0.2.1", true, false}, {"224.0.0.1", true, false},
	}
	for _, tt := range tests {
		if got := IsDialable(netip.MustParseAddr(tt.addr), tt.allowPrivate); got != tt.want {
			t.Errorf("IsDialable(%q, %v) = %v, want %v", tt.addr, tt.allowPrivate, got, tt.want)
		}
	}
}
