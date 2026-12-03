package server

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"qveil/internal/bufpool"
)

const (
	maxProbeRelays = 2048
	probeIdleTTL   = 45 * time.Second
)

type probeRelay struct {
	upstreamConn *net.UDPConn
	replyConn    *net.UDPConn
	clientAddr   *net.UDPAddr
	lastActiveNs atomic.Int64
	rxFromClient atomic.Uint64
	txToClient   atomic.Uint64
	closed       atomic.Bool
}

// MasqueradeManager transparently splices unauthorized or active-probe UDP/QUIC sessions
// to a genuine HTTP/3 origin (`masquerade_upstream`) with RFC 9000 3x anti-amplification protection.
type MasqueradeManager struct {
	upstreamSpec string
	metrics      *ServerMetrics

	mu           sync.RWMutex
	upstreamAddr *net.UDPAddr
	resolvedAt   time.Time
	relays       map[netip.AddrPort]*probeRelay
}

// NewMasqueradeManager creates an active-probe transparent UDP relay manager.
func NewMasqueradeManager(upstreamSpec string, metrics *ServerMetrics) *MasqueradeManager {
	return &MasqueradeManager{
		upstreamSpec: upstreamSpec,
		metrics:      metrics,
		relays:       make(map[netip.AddrPort]*probeRelay),
	}
}

func (m *MasqueradeManager) getUpstreamUDPAddr() (*net.UDPAddr, error) {
	m.mu.RLock()
	cached := m.upstreamAddr
	age := time.Since(m.resolvedAt)
	m.mu.RUnlock()

	if cached != nil && age < 3*time.Minute {
		return cached, nil
	}
	resolved, err := net.ResolveUDPAddr("udp", m.upstreamSpec)
	if err != nil {
		if cached != nil {
			return cached, nil
		}
		return nil, err
	}
	m.mu.Lock()
	m.upstreamAddr = resolved
	m.resolvedAt = time.Now()
	m.mu.Unlock()
	return resolved, nil
}

// ForwardIfExisting immediately forwards `pkt` if `clientKey` is already tracked as an unauthorized probe/browser.
func (m *MasqueradeManager) ForwardIfExisting(clientKey netip.AddrPort, pkt []byte) bool {
	m.mu.RLock()
	r := m.relays[clientKey]
	m.mu.RUnlock()
	if r == nil || r.closed.Load() {
		return false
	}
	r.lastActiveNs.Store(time.Now().UnixNano())
	r.rxFromClient.Add(uint64(len(pkt)))
	_, _ = r.upstreamConn.Write(pkt)
	m.metrics.ProbesForwardedPkts.Add(1)
	return true
}

// StartAndReplay creates a transparent UDP splice for `clientAddr` and replays all buffered Initial datagrams.
func (m *MasqueradeManager) StartAndReplay(replyConn *net.UDPConn, clientAddr *net.UDPAddr, clientKey netip.AddrPort, rawPackets [][]byte) {
	upAddr, err := m.getUpstreamUDPAddr()
	if err != nil {
		return
	}

	m.mu.Lock()
	r, exists := m.relays[clientKey]
	if !exists {
		if len(m.relays) >= maxProbeRelays {
			m.mu.Unlock()
			return
		}
		uConn, err := net.DialUDP("udp", nil, upAddr)
		if err != nil {
			m.mu.Unlock()
			return
		}
		addrCopy := *clientAddr
		r = &probeRelay{
			upstreamConn: uConn,
			replyConn:    replyConn,
			clientAddr:   &addrCopy,
		}
		r.lastActiveNs.Store(time.Now().UnixNano())
		m.relays[clientKey] = r
		m.metrics.ProbesMasqueraded.Add(1)
		go m.pumpUpstreamToClient(clientKey, r)
	}
	m.mu.Unlock()

	r.lastActiveNs.Store(time.Now().UnixNano())
	for _, p := range rawPackets {
		r.rxFromClient.Add(uint64(len(p)))
		_, _ = r.upstreamConn.Write(p)
		m.metrics.ProbesForwardedPkts.Add(1)
	}
}

func (m *MasqueradeManager) pumpUpstreamToClient(key netip.AddrPort, r *probeRelay) {
	bufPtr := bufpool.GetPacket()
	defer bufpool.PutPacket(bufPtr)
	buf := *bufPtr

	for {
		_ = r.upstreamConn.SetReadDeadline(time.Now().Add(probeIdleTTL))
		n, err := r.upstreamConn.Read(buf)
		if err != nil {
			break
		}
		maxAllowed := r.rxFromClient.Load() * 3
		if r.txToClient.Load()+uint64(n) > maxAllowed+1200 {
			continue
		}
		r.lastActiveNs.Store(time.Now().UnixNano())
		r.txToClient.Add(uint64(n))
		_, _ = r.replyConn.WriteToUDP(buf[:n], r.clientAddr)
	}

	r.closed.Store(true)
	_ = r.upstreamConn.Close()
	m.mu.Lock()
	if m.relays[key] == r {
		delete(m.relays, key)
	}
	m.mu.Unlock()
}

// SweepIdle closes expired probe relays.
func (m *MasqueradeManager) SweepIdle(now time.Time) {
	cutoff := now.Add(-probeIdleTTL).UnixNano()
	var stale []*probeRelay

	m.mu.Lock()
	for k, r := range m.relays {
		if r.closed.Load() || r.lastActiveNs.Load() < cutoff {
			stale = append(stale, r)
			delete(m.relays, k)
		}
	}
	m.mu.Unlock()

	for _, r := range stale {
		r.closed.Store(true)
		_ = r.upstreamConn.Close()
	}
}

// CloseAll terminates all active probe relays on server shutdown.
func (m *MasqueradeManager) CloseAll() {
	m.mu.Lock()
	all := make([]*probeRelay, 0, len(m.relays))
	for _, r := range m.relays {
		all = append(all, r)
	}
	clear(m.relays)
	m.mu.Unlock()

	for _, r := range all {
		r.closed.Store(true)
		_ = r.upstreamConn.Close()
	}
}
