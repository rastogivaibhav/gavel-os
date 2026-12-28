//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
)

// composeGuardedTCPDenials projects already-parsed remote address denials
// into the existing strict TCP allow-map representation. It does not
// authenticate remote policy, authorize admission or install kernel hooks.
// An empty result is an explicit deny-all TCP policy, never a fallback.
func composeGuardedTCPDenials(local, remote LinuxEnforcerConfig) (LinuxEnforcerConfig, error) {
	if !local.ProtectAll || !local.TCPOnly || len(local.MonitoredPIDs) != 0 ||
		len(local.BlockedIPv4) != 0 || len(local.BlockedIPv6) != 0 ||
		local.Proxy != (LinuxProxyConfig{}) || len(local.AllowedTCP) > 1024 {
		return LinuxEnforcerConfig{}, fmt.Errorf("invalid strict local TCP policy")
	}
	// The runtime policy parser supplies only address blocks for this
	// slice. Reject any other effective input, including disabled proxy
	// state with nonzero fields, rather than silently dropping it.
	if remote.ProtectAll || remote.TCPOnly || len(remote.MonitoredPIDs) != 0 ||
		len(remote.AllowedTCP) != 0 || remote.Proxy != (LinuxProxyConfig{}) {
		return LinuxEnforcerConfig{}, fmt.Errorf("unsupported remote TCP restriction")
	}
	deny4 := make(map[uint32]struct{}, len(remote.BlockedIPv4))
	for _, ip := range remote.BlockedIPv4 {
		deny4[ip] = struct{}{}
	}
	deny6 := make(map[[16]byte]struct{}, len(remote.BlockedIPv6))
	for _, ip := range remote.BlockedIPv6 {
		// parseIPv6 accepts native IPv6 only. A mapped entry must have
		// been parsed as IPv4; refuse a noncanonical remote config.
		if netip.AddrFrom16(ip).Is4In6() {
			return LinuxEnforcerConfig{}, fmt.Errorf("mapped IPv4 in remote IPv6 restrictions")
		}
		deny6[ip] = struct{}{}
	}
	out := LinuxEnforcerConfig{
		ProtectAll: true,
		TCPOnly: true,
		AllowedTCP: make([][20]byte, 0, len(local.AllowedTCP)),
	}
	for _, key := range local.AllowedTCP {
		var ip [16]byte
		copy(ip[:], key[:16])
		addr := netip.AddrFrom16(ip).Unmap()
		// Match the parser's literal address and port rules, including
		// the two zero padding bytes in the actual BPF map key.
		if addr.IsUnspecified() || addr.IsMulticast() ||
			binary.BigEndian.Uint16(key[16:18]) == 0 || key[18] != 0 || key[19] != 0 {
			return LinuxEnforcerConfig{}, fmt.Errorf("invalid strict local TCP endpoint key")
		}
		if addr.Is4() {
			v4 := addr.As4()
			if _, denied := deny4[binary.NativeEndian.Uint32(v4[:])]; denied {
				continue
			}
		} else if _, denied := deny6[ip]; denied {
			continue
		}
		out.AllowedTCP = append(out.AllowedTCP, key)
	}
	slices.SortFunc(out.AllowedTCP, func(a, b [20]byte) int { return bytes.Compare(a[:], b[:]) })
	out.AllowedTCP = slices.Compact(out.AllowedTCP)
	return out, nil
}
