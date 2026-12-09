package tools

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var (
	// RFC 6890 special-use IPv4 & IPv6 prefixes that must never be reachable via EgressProxy (#19).
	rfc6890BlockedPrefixes = mustParsePrefixes(
		// IPv4 special-use & internal ranges
		"0.0.0.0/8",       // RFC 1122 "This host on this network" (e.g. 0.1.2.3 -> local on Linux)
		"10.0.0.0/8",      // RFC 1918 Private-Use
		"100.64.0.0/10",   // RFC 6598 Shared Address Space (CGNAT / Tailscale / Alibaba 100.100.100.200)
		"127.0.0.0/8",     // RFC 1122 Loopback
		"169.254.0.0/16",  // RFC 3927 Link-Local & Cloud Metadata (169.254.169.254)
		"172.16.0.0/12",   // RFC 1918 Private-Use
		"192.0.0.0/24",    // RFC 6890 IETF Protocol Assignments
		"192.0.2.0/24",    // RFC 5737 TEST-NET-1
		"192.88.99.0/24",  // RFC 7526 Deprecated 6to4 Relay Anycast
		"192.168.0.0/16",  // RFC 1918 Private-Use
		"198.18.0.0/15",   // RFC 2544 Benchmarking
		"198.51.100.0/24", // RFC 5737 TEST-NET-2
		"203.0.113.0/24",  // RFC 5737 TEST-NET-3
		"224.0.0.0/4",     // RFC 5771 Multicast
		"240.0.0.0/4",     // RFC 1112 Reserved & Limited Broadcast (255.255.255.255/32)
		// IPv6 special-use, translation & internal ranges
		"::/128",         // RFC 4291 Unspecified
		"::1/128",        // RFC 4291 Loopback
		"::ffff:0:0/96",  // RFC 4291 IPv4-mapped (also unwrapped below)
		"64:ff9b::/96",   // RFC 6052 IPv4-IPv6 Well-Known NAT64
		"64:ff9b:1::/48", // RFC 8215 Local-Use NAT64
		"100::/64",       // RFC 6666 Discard-Only
		"2001::/23",      // RFC 2928 IETF Protocol Assignments (incl. Teredo 2001::/32)
		"2001:db8::/32",  // RFC 3849 Documentation
		"2002::/16",      // RFC 3056 6to4
		"fc00::/7",       // RFC 4193 Unique-Local (ULA)
		"fe80::/10",      // RFC 4291 Link-Local Unicast
		"fec0::/10",      // RFC 3879 Deprecated Site-Local
		"ff00::/8",       // RFC 4291 Multicast
	)

	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalPrefix     = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFourPrefix      = netip.MustParsePrefix("2002::/16")
	teredoPrefix         = netip.MustParsePrefix("2001::/32")
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// ExtractEmbeddedIPv4 unwraps IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::a.b.c.d`),
// NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), and Teredo (`2001::/32`) IPv6 addresses (#19).
func ExtractEmbeddedIPv4(addr netip.Addr) (netip.Addr, bool) {
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	if addr.Is4In6() {
		return addr.Unmap(), true
	}
	b := addr.As16()
	// NAT64 Well-Known (64:ff9b::/96) or Local-Use (64:ff9b:1::/48): embedded IPv4 in bytes 12..15
	if nat64WellKnownPrefix.Contains(addr) || nat64LocalPrefix.Contains(addr) {
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	}
	// 6to4 (2002::/16): embedded IPv4 in bytes 2..5
	if sixToFourPrefix.Contains(addr) {
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	// Teredo (2001::/32): obfuscated client IPv4 in bytes 12..15 XOR 0xffffffff
	if teredoPrefix.Contains(addr) {
		return netip.AddrFrom4([4]byte{b[12] ^ 0xff, b[13] ^ 0xff, b[14] ^ 0xff, b[15] ^ 0xff}), true
	}
	// Deprecated IPv4-compatible IPv6 (::a.b.c.d where top 96 bits are 0 and low 32 bits > 1)
	if binary.BigEndian.Uint64(b[0:8]) == 0 && binary.BigEndian.Uint32(b[8:12]) == 0 {
		low := binary.BigEndian.Uint32(b[12:16])
		if low > 1 {
			return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
		}
	}
	return netip.Addr{}, false
}

// IsBlockedSSRFAddr evaluates `netip.Addr` against RFC 6890 special-use prefixes and embedded IPv4 tunnels (#19).
func IsBlockedSSRFAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.WithZone("").Unmap()
	if v4, ok := ExtractEmbeddedIPv4(addr); ok {
		if IsBlockedSSRFAddr(v4) {
			return true
		}
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, pfx := range rfc6890BlockedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// IsBlockedSSRFIP blocks RFC 6890 special-use, CGNAT/Tailscale, NAT64/6to4/Teredo, loopback, private, and metadata IPs (#19).
func IsBlockedSSRFIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return IsBlockedSSRFAddr(addr)
}

// IsDomainAndPortAllowed enforces domain allowlist AND destination port restrictions (#19):
// bare domain entries in `allowedCSV` permit only port 443 (and port 80 for non-CONNECT HTTP);
// non-standard ports (e.g. 22, 25, 6379, 8443) require an explicit `host:port` or `.domain:port` entry.
func IsDomainAndPortAllowed(host, port string, isConnect bool, allowedCSV string) (domainOK bool, portOK bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	port = strings.TrimSpace(port)
	if host == "" || port == "" {
		return false, false
	}
	pNum, err := strconv.Atoi(port)
	if err != nil || pNum < 1 || pNum > 65535 || strconv.Itoa(pNum) != port {
		return false, false
	}
	defaultPortAllowed := port == "443" || (!isConnect && port == "80")

	matchedAnyDomain := false
	for _, raw := range strings.Split(allowedCSV, ",") {
		pat := strings.ToLower(strings.TrimSpace(raw))
		if pat == "" {
			continue
		}
		patHost := pat
		patPort := ""
		if idx := strings.LastIndexByte(pat, ':'); idx > 0 {
			patHost = pat[:idx]
			patPort = pat[idx+1:]
		}
		patHost = strings.TrimSuffix(patHost, ".")
		hostMatches := false
		if strings.HasPrefix(patHost, ".") {
			base := strings.TrimPrefix(patHost, ".")
			hostMatches = host == base || strings.HasSuffix(host, patHost)
		} else {
			hostMatches = host == patHost
		}
		if !hostMatches {
			continue
		}
		matchedAnyDomain = true
		if patPort != "" {
			if patPort == port {
				return true, true
			}
		} else if defaultPortAllowed {
			return true, true
		}
	}
	return matchedAnyDomain, false
}
