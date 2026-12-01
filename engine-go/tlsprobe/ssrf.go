package tlsprobe

import "net/netip"

// deniedPrefixes are special-use, metadata, documentation, multicast and
// non-routable ranges that must never be dialled. They are checked in addition
// to the netip classification helpers because several of these ranges are still
// reported as global unicast.
var deniedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	// 6to4 anycast relays are deprecated and can tunnel to arbitrary IPv4.
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// IsPublicIP reports whether addr is a globally routable unicast address that
// is safe to dial. IPv4-mapped IPv6 addresses are unmapped before
// classification so a mapped loopback, private, link-local, metadata or CGNAT
// address can never bypass the checks.
func IsPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.Zone() != "" {
		return false
	}

	addr = addr.Unmap()

	if !addr.IsGlobalUnicast() ||
		addr.IsLoopback() ||
		addr.IsUnspecified() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}

	for _, prefix := range deniedPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}

	return true
}

// Internal enterprise ranges the on-prem agent may dial when the operator opts
// in: RFC 1918 IPv4 and RFC 4193 IPv6 unique local addresses only. Loopback,
// link-local (including cloud metadata 169.254.169.254), CGNAT, multicast,
// unspecified and every other special-use range stay blocked.
var internalPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// IsInternalIP reports whether addr is an RFC 1918 or RFC 4193 address that an
// on-prem agent may probe. It never reports loopback, link-local, metadata,
// multicast, unspecified or public addresses.
func IsInternalIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.Zone() != "" {
		return false
	}

	addr = addr.Unmap()
	for _, prefix := range internalPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// IsDialable is the single dial decision: public addresses always, plus the
// RFC 1918/RFC 4193 internal ranges only when allowPrivate is explicitly set.
func IsDialable(addr netip.Addr, allowPrivate bool) bool {
	return IsPublicIP(addr) || (allowPrivate && IsInternalIP(addr))
}
