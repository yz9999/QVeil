package config

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var blockedPortsMap = map[uint16]struct{}{
	80: {}, 81: {}, 443: {}, 1080: {}, 1088: {}, 1194: {}, 1433: {}, 1521: {},
	1701: {}, 1723: {}, 1883: {}, 2049: {}, 2052: {}, 2053: {}, 2082: {}, 2083: {},
	2086: {}, 2087: {}, 2095: {}, 2096: {}, 2375: {}, 2376: {}, 3000: {}, 3128: {},
	3306: {}, 3389: {}, 4500: {}, 5000: {}, 5060: {}, 5432: {}, 5672: {}, 5900: {},
	6379: {}, 6443: {}, 7000: {}, 7890: {}, 7891: {}, 8000: {}, 8008: {}, 8080: {},
	8081: {}, 8088: {}, 8181: {}, 8443: {}, 8880: {}, 8888: {}, 9000: {}, 9090: {},
	9091: {}, 9100: {}, 9200: {}, 9443: {}, 10000: {}, 11211: {}, 27017: {}, 51820: {},
}

// IsBlockedPort reports whether `port` is a privileged (<1024) or blacklisted common web/service port.
func IsBlockedPort(port uint16) bool {
	if port < 1024 {
		return true
	}
	_, blocked := blockedPortsMap[port]
	return blocked
}

// PortRange represents an inclusive UDP port interval `[Start, End]`.
type PortRange struct {
	Start uint16
	End   uint16
}

// PortHopPool stores a compact set of port ranges supporting uniform random port hopping.
type PortHopPool struct {
	Ranges []PortRange
	total  uint64
}

// ParsePortHopSpec parses specs like `"20000-50000"` or `"24000-24100,35000,42000-42050"`.
func ParsePortHopSpec(spec string) (*PortHopPool, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "off" || spec == "none" {
		return nil, nil
	}
	parts := strings.Split(spec, ",")
	var ranges []PortRange
	var total uint64

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || lo < 1024 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid hop port range %q (must be within 1024..65535)", part)
			}
			ranges = append(ranges, PortRange{Start: uint16(lo), End: uint16(hi)})
			total += uint64(hi - lo + 1)
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1024 || p > 65535 {
				return nil, fmt.Errorf("invalid hop port %q", part)
			}
			if IsBlockedPort(uint16(p)) {
				return nil, fmt.Errorf("hop port %d is in the blocked common-port list", p)
			}
			ranges = append(ranges, PortRange{Start: uint16(p), End: uint16(p)})
			total++
		}
	}
	if len(ranges) == 0 {
		return nil, nil
	}
	return &PortHopPool{Ranges: ranges, total: total}, nil
}

// AddSinglePort ensures `port` (if valid and unblocked) is also part of the hop candidate pool.
func (p *PortHopPool) AddSinglePort(port uint16) {
	if p == nil || port == 0 || IsBlockedPort(port) {
		return
	}
	for _, r := range p.Ranges {
		if port >= r.Start && port <= r.End {
			return
		}
	}
	p.Ranges = append(p.Ranges, PortRange{Start: port, End: port})
	p.total++
}

// PickRandom uniformly samples an unblocked UDP port from the pool, avoiding `excludePort` when possible.
func (p *PortHopPool) PickRandom(excludePort uint16) uint16 {
	if p == nil || p.total == 0 {
		return excludePort
	}
	var rndBuf [8]byte
	for attempt := 0; attempt < 48; attempt++ {
		_, _ = rand.Read(rndBuf[:])
		idx := binary.BigEndian.Uint64(rndBuf[:]) % p.total
		var cand uint16
		for _, r := range p.Ranges {
			span := uint64(r.End-r.Start) + 1
			if idx < span {
				cand = r.Start + uint16(idx)
				break
			}
			idx -= span
		}
		if IsBlockedPort(cand) {
			continue
		}
		if cand != excludePort || p.total == 1 {
			return cand
		}
	}
	// Deterministic fallback scan if pool has 2 ports and RNG hit excludePort repeatedly
	for _, r := range p.Ranges {
		for c := r.Start; c <= r.End; c++ {
			if !IsBlockedPort(c) && c != excludePort {
				return c
			}
			if c == 65535 {
				break
			}
		}
	}
	return excludePort
}

// ExpandBounded enumerates all unblocked ports in the pool up to `maxCount` (for native multi-socket bind).
func (p *PortHopPool) ExpandBounded(maxCount int) ([]uint16, error) {
	if p == nil {
		return nil, nil
	}
	seen := make(map[uint16]struct{})
	var out []uint16
	for _, r := range p.Ranges {
		for port := r.Start; port <= r.End; port++ {
			if !IsBlockedPort(port) {
				if _, dup := seen[port]; !dup {
					seen[port] = struct{}{}
					out = append(out, port)
					if len(out) > maxCount {
						return nil, errors.New("native hop_ports exceeds max socket count; use Linux nftables/iptables REDIRECT for wide ranges")
					}
				}
			}
			if port == 65535 {
				break
			}
		}
	}
	return out, nil
}

// ParseHopIntervalSpec parses `"15-40"` (seconds) or `"25"` (seconds) into `(minMs, maxMs)`.
func ParseHopIntervalSpec(spec string) (int, int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 15000, 40000, nil
	}
	if strings.Contains(spec, "-") {
		parts := strings.SplitN(spec, "-", 2)
		loSec, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		hiSec, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || loSec < 1 || hiSec < loSec || hiSec > 3600 {
			return 0, 0, fmt.Errorf("invalid hop_int %q (expected minSec-maxSec, e.g. 15-40)", spec)
		}
		return loSec * 1000, hiSec * 1000, nil
	}
	sec, err := strconv.Atoi(spec)
	if err != nil || sec < 1 || sec > 3600 {
		return 0, 0, fmt.Errorf("invalid hop_int %q", spec)
	}
	return sec * 1000, sec * 1000, nil
}
