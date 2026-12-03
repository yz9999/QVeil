package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// UserStats tracks atomic per-user traffic and session telemetry.
type UserStats struct {
	Name       string
	Handshakes atomic.Uint64
	TxBytes    atomic.Uint64
	RxBytes    atomic.Uint64
}

// ServerMetrics aggregates lock-free server-wide and per-user observability counters.
type ServerMetrics struct {
	StartedAt            time.Time
	HandshakesAccepted   atomic.Uint64
	PortMigrationsTotal  atomic.Uint64
	CIDRotationsTotal    atomic.Uint64
	TCPFallbackSessions  atomic.Uint64
	ProbesMasqueraded    atomic.Uint64
	TCPProbesMasqueraded atomic.Uint64
	ProbesForwardedPkts  atomic.Uint64
	ACLBlockedTotal      atomic.Uint64
	ActiveSessions       atomic.Int64
	ActiveTCPStreams     atomic.Int64
	ActiveUDPFlows       atomic.Int64
	TotalTxBytes         atomic.Uint64
	TotalRxBytes         atomic.Uint64

	users sync.Map // map[string]*UserStats
}

// NewServerMetrics creates a new lock-free telemetry registry.
func NewServerMetrics() *ServerMetrics {
	return &ServerMetrics{StartedAt: time.Now()}
}

// User returns or creates atomic stats for `name`.
func (m *ServerMetrics) User(name string) *UserStats {
	if v, ok := m.users.Load(name); ok {
		return v.(*UserStats)
	}
	created := &UserStats{Name: name}
	actual, _ := m.users.LoadOrStore(name, created)
	return actual.(*UserStats)
}

// StartAdminServer starts an optional HTTP `/healthz` & `/metrics` server (recommended on 127.0.0.1).
func StartAdminServer(listenAddr string, m *ServerMetrics, fecRecoveredFn func() uint64) (*http.Server, net.Listener, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":               "ok",
			"uptime_sec":           int64(time.Since(m.StartedAt).Seconds()),
			"active_sessions":      m.ActiveSessions.Load(),
			"active_tcp_streams":   m.ActiveTCPStreams.Load(),
			"active_udp_flows":     m.ActiveUDPFlows.Load(),
			"handshakes_total":     m.HandshakesAccepted.Load(),
			"port_hops_total":      m.PortMigrationsTotal.Load(),
			"cid_rotations_total":  m.CIDRotationsTotal.Load(),
			"tcp_fallback_total":   m.TCPFallbackSessions.Load(),
			"masqueraded_probes":   m.ProbesMasqueraded.Load(),
			"tcp_probes_spliced":   m.TCPProbesMasqueraded.Load(),
		})
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		var sb strings.Builder
		fmt.Fprintf(&sb, "qveil_uptime_seconds %d\n", int64(time.Since(m.StartedAt).Seconds()))
		fmt.Fprintf(&sb, "qveil_handshakes_accepted_total %d\n", m.HandshakesAccepted.Load())
		fmt.Fprintf(&sb, "qveil_port_migrations_total %d\n", m.PortMigrationsTotal.Load())
		fmt.Fprintf(&sb, "qveil_cid_rotations_total %d\n", m.CIDRotationsTotal.Load())
		fmt.Fprintf(&sb, "qveil_tcp_fallback_sessions_total %d\n", m.TCPFallbackSessions.Load())
		fmt.Fprintf(&sb, "qveil_probes_masqueraded_total %d\n", m.ProbesMasqueraded.Load())
		fmt.Fprintf(&sb, "qveil_tcp_probes_masqueraded_total %d\n", m.TCPProbesMasqueraded.Load())
		fmt.Fprintf(&sb, "qveil_probes_forwarded_packets_total %d\n", m.ProbesForwardedPkts.Load())
		fmt.Fprintf(&sb, "qveil_acl_blocked_total %d\n", m.ACLBlockedTotal.Load())
		fmt.Fprintf(&sb, "qveil_active_sessions %d\n", m.ActiveSessions.Load())
		fmt.Fprintf(&sb, "qveil_active_tcp_streams %d\n", m.ActiveTCPStreams.Load())
		fmt.Fprintf(&sb, "qveil_active_udp_flows %d\n", m.ActiveUDPFlows.Load())
		fmt.Fprintf(&sb, "qveil_tx_bytes_total %d\n", m.TotalTxBytes.Load())
		fmt.Fprintf(&sb, "qveil_rx_bytes_total %d\n", m.TotalRxBytes.Load())
		if fecRecoveredFn != nil {
			fmt.Fprintf(&sb, "qveil_fec_recovered_packets_total %d\n", fecRecoveredFn())
		}
		m.users.Range(func(_, value any) bool {
			u := value.(*UserStats)
			fmt.Fprintf(&sb, "qveil_user_tx_bytes_total{user=%q} %d\n", u.Name, u.TxBytes.Load())
			fmt.Fprintf(&sb, "qveil_user_rx_bytes_total{user=%q} %d\n", u.Name, u.RxBytes.Load())
			fmt.Fprintf(&sb, "qveil_user_handshakes_total{user=%q} %d\n", u.Name, u.Handshakes.Load())
			return true
		})
		_, _ = w.Write([]byte(sb.String()))
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return srv, ln, nil
}

// ShutdownAdminServer gracefully stops the optional metrics HTTP server.
func ShutdownAdminServer(srv *http.Server) {
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
