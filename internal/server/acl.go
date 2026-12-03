// Package server implements the production QVeil UDP proxy server, including 64-way sharded
// session routing, multi-worker SO_REUSEPORT sockets, active-probe HTTP/3 upstream splicing,
// anti-SSRF/DNS-rebinding ACLs, Prometheus telemetry, and live SIGHUP credential hot-reload.
package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
)

var (
	ErrACLBlocked   = errors.New("acl: outbound destination blocked by private/bogon IP policy")
	ErrNoValidAddrs = errors.New("acl: no valid IP address resolved for host")
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

// OutboundACL enforces SSRF / private-network isolation and eliminates DNS-rebinding TOCTOU
// by returning a verified `netip.AddrPort` used directly by outbound TCP/UDP sockets.
type OutboundACL struct {
	blockPrivate bool
	resolver     *net.Resolver
}

// NewOutboundACL creates an outbound address policy verifier.
func NewOutboundACL(blockPrivate bool) *OutboundACL {
	return &OutboundACL{
		blockPrivate: blockPrivate,
		resolver:     net.DefaultResolver,
	}
}

// IsDisallowedAddr reports whether `ip` belongs to loopback, RFC1918, CGNAT, link-local/metadata, or multicast space.
func IsDisallowedAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		cgnatPrefix.Contains(ip) ||
		benchmarkPrefix.Contains(ip)
}

// ResolveAndVerify resolves `host` once and returns an ACL-verified `netip.AddrPort`.
func (a *OutboundACL) ResolveAndVerify(ctx context.Context, host string, port uint16) (netip.AddrPort, error) {
	if port == 0 {
		return netip.AddrPort{}, errors.New("acl: port 0 is disallowed")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if a.blockPrivate && IsDisallowedAddr(ip) {
			return netip.AddrPort{}, fmt.Errorf("%w: %s", ErrACLBlocked, ip)
		}
		return netip.AddrPortFrom(ip, port), nil
	}

	addrs, err := a.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return netip.AddrPort{}, fmt.Errorf("%w: %s (%v)", ErrNoValidAddrs, host, err)
	}

	var chosen netip.Addr
	sawBlocked := false
	for _, cand := range addrs {
		u := cand.Unmap()
		if a.blockPrivate && IsDisallowedAddr(u) {
			sawBlocked = true
			continue
		}
		if u.Is4() {
			chosen = u
			break
		}
		if !chosen.IsValid() {
			chosen = u
		}
	}
	if !chosen.IsValid() {
		if sawBlocked {
			return netip.AddrPort{}, fmt.Errorf("%w: %s", ErrACLBlocked, host)
		}
		return netip.AddrPort{}, ErrNoValidAddrs
	}
	return netip.AddrPortFrom(chosen, port), nil
}
