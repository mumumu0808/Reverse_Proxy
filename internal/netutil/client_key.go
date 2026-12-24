package netutil

import "net/netip"

// ClientKey 返回按来源计数用的键：IPv4 为完整地址，IPv6 归并到 /64，
// 因为单一用户通常掌握整个 /64，逐地址计数可被轻易绕过。无法解析时原样返回。
func ClientKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.Prefix(64)
	if err != nil {
		return ip
	}
	return prefix.String()
}
