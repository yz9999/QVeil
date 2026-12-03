package server

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"qveil/internal/bufpool"
	"qveil/internal/config"
	qcrypto "qveil/internal/crypto"
	"qveil/internal/transport"
	"qveil/internal/wire"
)

const (
	numSessionShards   = 64
	numPendingShards   = 16
	maxPendingPerShd   = 256
	spareCIDPoolTarget = 8
)

// PacketListenerFunc creates a bound `*net.UDPConn` (allowing Linux `SO_REUSEPORT` injection).
type PacketListenerFunc func(ctx context.Context, addr string, bufBytes int) (*net.UDPConn, error)

type udpNatFlow struct {
	conn         *net.UDPConn
	lastActiveNs atomic.Int64
	closed       atomic.Bool
}

type serverSession struct {
	serverCID [wire.CIDLen]byte
	userName  string
	userStats *UserStats
	sess      *transport.Session
	replyConn atomic.Pointer[net.UDPConn]
	replyAddr atomic.Pointer[net.UDPAddr]
	tcpConn   net.Conn

	lastRxCIDBits atomic.Uint64
	nextCIDSeq    atomic.Uint64
	cidMu         sync.Mutex
	activeCIDs    map[[wire.CIDLen]byte]struct{}

	flowsMu   sync.RWMutex
	udpFlows  map[uint64]*udpNatFlow
	closeOnce sync.Once
}

type sessionShard struct {
	mu    sync.RWMutex
	byCID map[[wire.CIDLen]byte]*serverSession
}

type pendingInitial struct {
	initialDCID   [wire.CIDLen]byte
	clientSCID    [wire.CIDLen]byte
	replyConn     *net.UDPConn
	clientAddr    *net.UDPAddr
	clientKey     netip.AddrPort
	createdAt     time.Time
	rawDatagrams  [][]byte
	cryptoChunks  map[uint64][]byte
	early0RTTPkts [][]byte
}

func (p *pendingInitial) reassembleContiguous() []byte {
	var out []byte
	var cursor uint64
	for {
		chunk, ok := p.cryptoChunks[cursor]
		if !ok {
			break
		}
		out = append(out, chunk...)
		cursor += uint64(len(chunk))
	}
	return out
}

type pendingShard struct {
	mu    sync.Mutex
	items map[[wire.CIDLen]byte]*pendingInitial
}

// Server is the production high-concurrency Go QVeil dual-stack (UDP HTTP/3 + TCP TLS 1.3) proxy server.
type Server struct {
	cfg          *config.ServerConfig
	logger       *slog.Logger
	privKey      *ecdh.PrivateKey
	allowedUsers atomic.Pointer[map[[8]byte]string]
	replayFilter *qcrypto.ReplayFilter
	shapingSched *wire.ShapingSchedule
	acl          *OutboundACL
	masquerade   *MasqueradeManager
	Metrics      *ServerMetrics

	dialTimeout    time.Duration
	sessionIdleTTL time.Duration
	udpFlowIdleTTL time.Duration

	shards        [numSessionShards]sessionShard
	pendingShards [numPendingShards]pendingShard

	listenFn  PacketListenerFunc
	udpConns  []*net.UDPConn
	tcpLn     net.Listener
	tcpConnsM sync.Mutex
	tcpConns  map[net.Conn]struct{}
	adminSrv  *http.Server
	adminAddr string

	wg       sync.WaitGroup
	stopOnce sync.Once
	stopCh   chan struct{}
}

// New constructs a validated QVeil Go Server ready to `Start(ctx)`.
func New(cfg *config.ServerConfig, logger *slog.Logger, listenFn PacketListenerFunc) (*Server, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	skBytes, err := config.DecodeKey32(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	privKey, err := ecdh.X25519().NewPrivateKey(skBytes)
	if err != nil {
		return nil, err
	}

	userMap, err := buildUserMap(cfg.Users)
	if err != nil {
		return nil, err
	}

	metrics := NewServerMetrics()
	blockPriv := cfg.BlockPrivateIPs == nil || *cfg.BlockPrivateIPs

	srv := &Server{
		cfg:            cfg,
		logger:         logger,
		privKey:        privKey,
		replayFilter:   qcrypto.NewReplayFilter(qcrypto.AuthClockSkewMs),
		shapingSched:   wire.ParseShapingSchedule(cfg.ShapingScheme),
		acl:            NewOutboundACL(blockPriv),
		masquerade:     NewMasqueradeManager(cfg.MasqueradeUpstream, metrics),
		Metrics:        metrics,
		dialTimeout:    time.Duration(cfg.DialTimeoutMs) * time.Millisecond,
		sessionIdleTTL: time.Duration(cfg.SessionIdleSec) * time.Second,
		udpFlowIdleTTL: time.Duration(cfg.UDPFlowIdleSec) * time.Second,
		listenFn:       listenFn,
		tcpConns:       make(map[net.Conn]struct{}, 16),
		stopCh:         make(chan struct{}),
	}
	srv.allowedUsers.Store(&userMap)

	for i := range srv.shards {
		srv.shards[i].byCID = make(map[[wire.CIDLen]byte]*serverSession, 32)
	}
	for i := range srv.pendingShards {
		srv.pendingShards[i].items = make(map[[wire.CIDLen]byte]*pendingInitial, 16)
	}
	return srv, nil
}

func buildUserMap(entries []config.UserEntry) (map[[8]byte]string, error) {
	m := make(map[[8]byte]string, len(entries))
	for _, u := range entries {
		sid, err := config.DecodeShortID(u.ShortID)
		if err != nil {
			return nil, err
		}
		name := u.Name
		if name == "" {
			name = "user"
		}
		m[sid] = name
	}
	return m, nil
}

// ReloadUsers atomically swaps the authorized `short_id` table (`SIGHUP` hot-reload) with zero downtime.
func (s *Server) ReloadUsers(entries []config.UserEntry) error {
	if len(entries) == 0 {
		return errors.New("cannot reload empty user set")
	}
	m, err := buildUserMap(entries)
	if err != nil {
		return err
	}
	s.allowedUsers.Store(&m)
	s.logger.Info("hot-reloaded authorized short_ids", "users", len(m))
	return nil
}

// BoundUDPAddr returns the primary bound UDP address.
func (s *Server) BoundUDPAddr() *net.UDPAddr {
	if len(s.udpConns) == 0 {
		return nil
	}
	return s.udpConns[0].LocalAddr().(*net.UDPAddr)
}

// BoundTCPAddr returns the same-port TCP TLS 1.3 listener address (nil if `DisableTCP` is set).
func (s *Server) BoundTCPAddr() *net.TCPAddr {
	if s.tcpLn == nil {
		return nil
	}
	return s.tcpLn.Addr().(*net.TCPAddr)
}

// BoundAllUDPPorts returns all unique local UDP ports bound by this server (primary + native hop_ports).
func (s *Server) BoundAllUDPPorts() []uint16 {
	seen := make(map[uint16]struct{}, len(s.udpConns))
	var out []uint16
	for _, c := range s.udpConns {
		p := uint16(c.LocalAddr().(*net.UDPAddr).Port)
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}

// BoundAdminAddr returns the bound localhost admin HTTP address if enabled.
func (s *Server) BoundAdminAddr() string {
	return s.adminAddr
}

// Start binds UDP worker socket(s), same-port TCP TLS 1.3 listener, optional metrics server, and GC workers.
func (s *Server) Start(ctx context.Context) error {
	workers := s.cfg.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers > 8 {
			workers = 8
		}
	}
	if s.listenFn == nil {
		workers = 1
		s.listenFn = defaultListenUDP
	}

	listenHost, listenPortStr, splitErr := net.SplitHostPort(s.cfg.Listen)
	if splitErr != nil {
		listenHost = "0.0.0.0"
		listenPortStr = "38492"
	}

	if !s.cfg.DisableTCP && (listenPortStr == "0" || listenPortStr == "") {
		// Ephemeral `:0` mode: coordinate TCP and UDP so both bind the exact same ephemeral port!
		var bound bool
		for attempt := 0; attempt < 12; attempt++ {
			tln, tErr := net.Listen("tcp", net.JoinHostPort(listenHost, "0"))
			if tErr != nil {
				return tErr
			}
			chosenPort := strconv.Itoa(tln.Addr().(*net.TCPAddr).Port)
			targetAddr := net.JoinHostPort(listenHost, chosenPort)
			uConn, uErr := s.listenFn(ctx, targetAddr, s.cfg.SocketBufBytes)
			if uErr != nil {
				_ = tln.Close()
				continue
			}
			s.tcpLn = tln
			s.udpConns = append(s.udpConns, uConn)
			for i := 1; i < workers; i++ {
				extra, err := s.listenFn(ctx, targetAddr, s.cfg.SocketBufBytes)
				if err != nil {
					break
				}
				s.udpConns = append(s.udpConns, extra)
			}
			bound = true
			break
		}
		if !bound {
			return errors.New("failed to bind coordinated ephemeral TCP+UDP port")
		}
	} else {
		for i := 0; i < workers; i++ {
			conn, err := s.listenFn(ctx, s.cfg.Listen, s.cfg.SocketBufBytes)
			if err != nil {
				if i > 0 {
					break
				}
				return err
			}
			s.udpConns = append(s.udpConns, conn)
		}
		if !s.cfg.DisableTCP {
			primaryPort := strconv.Itoa(s.udpConns[0].LocalAddr().(*net.UDPAddr).Port)
			tln, err := net.Listen("tcp", net.JoinHostPort(listenHost, primaryPort))
			if err != nil {
				for _, c := range s.udpConns {
					_ = c.Close()
				}
				return err
			}
			s.tcpLn = tln
		}
	}

	if s.cfg.HopPorts != "" {
		pool, err := config.ParsePortHopSpec(s.cfg.HopPorts)
		if err != nil {
			s.cleanupListeners()
			return err
		}
		extraPorts, err := pool.ExpandBounded(128)
		if err != nil {
			s.cleanupListeners()
			return err
		}
		primaryPort := uint16(s.udpConns[0].LocalAddr().(*net.UDPAddr).Port)
		for _, hp := range extraPorts {
			if hp == primaryPort {
				continue
			}
			hConn, hErr := defaultListenUDP(ctx, net.JoinHostPort(listenHost, strconv.Itoa(int(hp))), s.cfg.SocketBufBytes)
			if hErr != nil {
				continue
			}
			s.udpConns = append(s.udpConns, hConn)
		}
	}

	if s.cfg.AdminListen != "" {
		admSrv, admLn, err := StartAdminServer(s.cfg.AdminListen, s.Metrics, s.totalFECRecovered)
		if err != nil {
			s.cleanupListeners()
			return err
		}
		s.adminSrv = admSrv
		s.adminAddr = admLn.Addr().String()
	}

	for _, conn := range s.udpConns {
		c := conn
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.readLoop(c)
		}()
	}

	if s.tcpLn != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.acceptTCPLoop()
		}()
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.gcLoop()
	}()

	s.logger.Info(
		"QVeil Go PQ-H3/TLS13 dual-stack server started",
		"udp_listen", s.BoundUDPAddr().String(),
		"tcp_enabled", s.tcpLn != nil,
		"workers", len(s.udpConns),
		"masquerade", s.cfg.MasqueradeUpstream,
		"strict_1rtt_pq", !s.cfg.Enable0RTT,
	)
	return nil
}

func (s *Server) cleanupListeners() {
	if s.tcpLn != nil {
		_ = s.tcpLn.Close()
		s.tcpLn = nil
	}
	for _, c := range s.udpConns {
		_ = c.Close()
	}
	s.udpConns = nil
}

func defaultListenUDP(_ context.Context, addr string, bufBytes int) (*net.UDPConn, error) {
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", uaddr)
	if err != nil {
		return nil, err
	}
	if bufBytes > 0 {
		_ = conn.SetReadBuffer(bufBytes)
		_ = conn.SetWriteBuffer(bufBytes)
	}
	return conn, nil
}

func (s *Server) totalFECRecovered() uint64 {
	seen := make(map[*serverSession]struct{}, 32)
	var sum uint64
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.RLock()
		for _, ss := range sh.byCID {
			if _, dup := seen[ss]; !dup {
				seen[ss] = struct{}{}
				sum += ss.sess.FECRecovered()
			}
		}
		sh.mu.RUnlock()
	}
	return sum
}

func (s *Server) readLoop(conn *net.UDPConn) {
	for {
		bufPtr := bufpool.GetPacket()
		buf := *bufPtr
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			bufpool.PutPacket(bufPtr)
			select {
			case <-s.stopCh:
				return
			default:
				continue
			}
		}
		if n > 0 {
			s.handleDatagram(conn, addr, buf[:n])
		}
		bufpool.PutPacket(bufPtr)
	}
}

func udpAddrToAddrPort(a *net.UDPAddr) netip.AddrPort {
	if a == nil {
		return netip.AddrPort{}
	}
	ip, ok := netip.AddrFromSlice(a.IP)
	if !ok {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(a.Port))
}

func (s *Server) handleDatagram(conn *net.UDPConn, addr *net.UDPAddr, pkt []byte) {
	clientKey := udpAddrToAddrPort(addr)

	if s.masquerade.ForwardIfExisting(clientKey, pkt) {
		return
	}

	if (pkt[0]&0xC0) == 0x40 && len(pkt) >= 1+wire.CIDLen+20 {
		var cid [wire.CIDLen]byte
		copy(cid[:], pkt[1:1+wire.CIDLen])

		sh := &s.shards[cid[0]&(numSessionShards-1)]
		sh.mu.RLock()
		ss := sh.byCID[cid]
		sh.mu.RUnlock()

		if ss != nil {
			if ss.sess.FeedShortPacket(pkt) {
				cidBits := binary.BigEndian.Uint64(cid[:])
				if prev := ss.lastRxCIDBits.Swap(cidBits); prev != 0 && prev != cidBits {
					s.Metrics.CIDRotationsTotal.Add(1)
				}
				curAddr := ss.replyAddr.Load()
				curConn := ss.replyConn.Load()
				if curConn != conn || curAddr == nil || curAddr.Port != addr.Port || !curAddr.IP.Equal(addr.IP) {
					addrCopy := *addr
					ss.replyAddr.Store(&addrCopy)
					ss.replyConn.Store(conn)
					s.Metrics.PortMigrationsTotal.Add(1)
				}
			}
			return
		}

		if s.cfg.Enable0RTT {
			psh := &s.pendingShards[cid[0]&(numPendingShards-1)]
			psh.mu.Lock()
			if pend, ok := psh.items[cid]; ok {
				if len(pend.early0RTTPkts) < 64 {
					pend.early0RTTPkts = append(pend.early0RTTPkts, append([]byte(nil), pkt...))
				}
				psh.mu.Unlock()
				return
			}
			psh.mu.Unlock()
		}
	}

	// Absorb client's post-Initial QUIC Long-Header `Handshake` (`0xE0`) Finished mimic packet on established sessions
	if wire.IsQUICHandshakePacket(pkt) && int(pkt[5]) == wire.CIDLen && len(pkt) >= 6+wire.CIDLen {
		var cid [wire.CIDLen]byte
		copy(cid[:], pkt[6:6+wire.CIDLen])
		sh := &s.shards[cid[0]&(numSessionShards-1)]
		sh.mu.RLock()
		ss := sh.byCID[cid]
		sh.mu.RUnlock()
		if ss != nil {
			return
		}
	}

	unpacked, ok := wire.UnpackQUICInitialPacket(pkt, nil, "client in")
	if !ok || len(unpacked.DCID) != wire.CIDLen || len(unpacked.SCID) != wire.CIDLen {
		rawCopy := append([]byte(nil), pkt...)
		go s.masquerade.StartAndReplay(conn, addr, clientKey, [][]byte{rawCopy})
		return
	}

	var serverCID, clientCID [wire.CIDLen]byte
	copy(serverCID[:], unpacked.DCID)
	copy(clientCID[:], unpacked.SCID)

	sh := &s.shards[serverCID[0]&(numSessionShards-1)]
	sh.mu.RLock()
	alreadyActive := sh.byCID[serverCID] != nil
	sh.mu.RUnlock()
	if alreadyActive {
		return
	}

	psh := &s.pendingShards[serverCID[0]&(numPendingShards-1)]
	psh.mu.Lock()
	pend, exists := psh.items[serverCID]
	if !exists {
		if len(psh.items) >= maxPendingPerShd {
			psh.mu.Unlock()
			return
		}
		addrCopy := *addr
		pend = &pendingInitial{
			initialDCID:  serverCID,
			clientSCID:   clientCID,
			replyConn:    conn,
			clientAddr:   &addrCopy,
			clientKey:    clientKey,
			createdAt:    time.Now(),
			cryptoChunks: make(map[uint64][]byte, 4),
		}
		psh.items[serverCID] = pend
	}
	pend.rawDatagrams = append(pend.rawDatagrams, append([]byte(nil), pkt...))
	pend.cryptoChunks[unpacked.CryptoOffset] = unpacked.CryptoData

	reassembled := pend.reassembleContiguous()
	if len(reassembled) < 4 {
		if len(pend.rawDatagrams) > 6 {
			raws := pend.rawDatagrams
			delete(psh.items, serverCID)
			psh.mu.Unlock()
			go s.masquerade.StartAndReplay(conn, addr, clientKey, raws)
			return
		}
		psh.mu.Unlock()
		return
	}
	expectedHSLen := 4 + (int(reassembled[1])<<16 | int(reassembled[2])<<8 | int(reassembled[3]))
	if len(reassembled) < expectedHSLen {
		if len(pend.rawDatagrams) > 6 || expectedHSLen > 8192 {
			raws := pend.rawDatagrams
			delete(psh.items, serverCID)
			psh.mu.Unlock()
			go s.masquerade.StartAndReplay(conn, addr, clientKey, raws)
			return
		}
		psh.mu.Unlock()
		return
	}

	delete(psh.items, serverCID)
	rawBatch := pend.rawDatagrams
	early0RTT := pend.early0RTTPkts
	psh.mu.Unlock()

	parsedCH, validCH := wire.ParseTLS13ClientHello(reassembled)
	if !validCH || len(parsedCH.KeyShare0x11EC) == 0 {
		go s.masquerade.StartAndReplay(conn, addr, clientKey, rawBatch)
		return
	}

	usersMap := *s.allowedUsers.Load()
	accept, authOK := qcrypto.ServerVerifyAndAccept(
		s.privKey,
		usersMap,
		s.replayFilter,
		parsedCH.ClientRandom,
		parsedCH.SessionID,
		parsedCH.KeyShare0x11EC,
		time.Now().UnixMilli(),
	)
	if !authOK {
		go s.masquerade.StartAndReplay(conn, addr, clientKey, rawBatch)
		return
	}

	s.establishSession(conn, addr, serverCID, clientCID, parsedCH.SessionID, accept, early0RTT)
}

func (s *Server) establishSession(
	conn *net.UDPConn,
	addr *net.UDPAddr,
	serverCID, clientCID [wire.CIDLen]byte,
	echoSessionID []byte,
	accept *qcrypto.ServerAcceptResult,
	early0RTT [][]byte,
) {
	uStats := s.Metrics.User(accept.UserName)
	uStats.Handshakes.Add(1)
	s.Metrics.HandshakesAccepted.Add(1)
	s.Metrics.ActiveSessions.Add(1)

	addrCopy := *addr
	ss := &serverSession{
		serverCID:  serverCID,
		userName:   accept.UserName,
		userStats:  uStats,
		activeCIDs: map[[wire.CIDLen]byte]struct{}{serverCID: {}},
		udpFlows:   make(map[uint64]*udpNatFlow),
	}
	ss.lastRxCIDBits.Store(binary.BigEndian.Uint64(serverCID[:]))
	ss.replyConn.Store(conn)
	ss.replyAddr.Store(&addrCopy)

	var zeroSuite *qcrypto.TrafficCipherSuite
	if s.cfg.Enable0RTT {
		zeroSuite = accept.ZeroRTTC2S
	}

	sess := transport.NewSession(transport.SessionConfig{
		IsClient:     false,
		PeerDCID:     clientCID,
		ShapingSched: s.shapingSched,
		TargetTxMbps: s.cfg.TxMbps,
		FECMode:      s.cfg.FECMode,
		FECK:         s.cfg.FECK,
		C2S0RTT:      zeroSuite,
		Tx1RTT:       accept.S2C1RTT,
		Rx1RTT:       accept.C2S1RTT,
		SendUDP: func(pkt []byte) {
			rc := ss.replyConn.Load()
			ra := ss.replyAddr.Load()
			if rc != nil && ra != nil {
				_, _ = rc.WriteToUDP(pkt, ra)
			}
		},
		OnRetireConnID: func(oldCID [wire.CIDLen]byte) {
			s.retireSessionCID(ss, oldCID)
		},
		OnTrafficBytes: func(tx, rx uint64) {
			if tx > 0 {
				s.Metrics.TotalTxBytes.Add(tx)
				uStats.TxBytes.Add(tx)
			}
			if rx > 0 {
				s.Metrics.TotalRxBytes.Add(rx)
				uStats.RxBytes.Add(rx)
			}
		},
		OnConnectTCP: func(st *transport.ReliableStream, host string, port uint16) {
			s.handleConnectTCP(st, host, port)
		},
		OnUDPDatagram: func(flowID uint64, host string, port uint16, payload []byte) {
			s.handleUDPDatagram(ss, flowID, host, port, payload)
		},
	})
	ss.sess = sess

	sh := &s.shards[serverCID[0]&(numSessionShards-1)]
	sh.mu.Lock()
	sh.byCID[serverCID] = ss
	sh.mu.Unlock()

	// 1. Send RFC 9001 QUIC Initial ServerHello flight
	shBytes := wire.BuildTLS13ServerHello(accept.ServerRandom, echoSessionID, accept.ServerKeyShare[:])
	const splitAt = 850
	p0, err0 := wire.PackQUICInitialPacket(clientCID[:], serverCID[:], 0, 0, shBytes[:splitAt], serverCID[:], "server in", 1200)
	p1, err1 := wire.PackQUICInitialPacket(clientCID[:], serverCID[:], 1, splitAt, shBytes[splitAt:], serverCID[:], "server in", 1200)
	if err0 == nil {
		_, _ = conn.WriteToUDP(p0, &addrCopy)
	}
	if err1 == nil {
		_, _ = conn.WriteToUDP(p1, &addrCopy)
	}

	// 2. Send authentic QUIC Long-Header `Handshake` (`0xE0`) flight (~2.3-2.5 KB EncryptedExtensions/Cert/Finished mimic)
	var hsJitter [2]byte
	_, _ = rand.Read(hsJitter[:])
	if hs0, hErr0 := wire.PackQUICHandshakeMimicPacket(clientCID[:], serverCID[:], 0, 1180+int(hsJitter[0]%48), accept.S2C1RTT); hErr0 == nil {
		_, _ = conn.WriteToUDP(hs0, &addrCopy)
	}
	if hs1, hErr1 := wire.PackQUICHandshakeMimicPacket(clientCID[:], serverCID[:], 1, 1120+int(hsJitter[1]%96), accept.S2C1RTT); hErr1 == nil {
		_, _ = conn.WriteToUDP(hs1, &addrCopy)
	}

	// 3. Promote to 1-RTT & issue 8 unlinkable spare Connection IDs for future Port+DCID hops
	sess.PromoteTo1RTT(accept.S2C1RTT, accept.C2S1RTT, true)
	s.issueSpareCIDs(ss, spareCIDPoolTarget)

	if s.cfg.Enable0RTT {
		for _, early := range early0RTT {
			sess.FeedShortPacket(early)
		}
	}
}

func (s *Server) issueSpareCIDs(ss *serverSession, count int) {
	for i := 0; i < count; i++ {
		if ss.sess.Closed() {
			return
		}
		var cid [wire.CIDLen]byte
		registered := false
		for attempt := 0; attempt < 8; attempt++ {
			if _, err := rand.Read(cid[:]); err != nil {
				return
			}
			sh := &s.shards[cid[0]&(numSessionShards-1)]
			sh.mu.Lock()
			if sh.byCID[cid] == nil {
				sh.byCID[cid] = ss
				registered = true
			}
			sh.mu.Unlock()
			if registered {
				break
			}
		}
		if !registered {
			continue
		}
		ss.cidMu.Lock()
		ss.activeCIDs[cid] = struct{}{}
		seq := ss.nextCIDSeq.Add(1)
		ss.cidMu.Unlock()

		ss.sess.SendNewConnID(seq, cid)
	}
}

func (s *Server) retireSessionCID(ss *serverSession, oldCID [wire.CIDLen]byte) {
	ss.cidMu.Lock()
	if _, exists := ss.activeCIDs[oldCID]; !exists || len(ss.activeCIDs) <= 1 {
		ss.cidMu.Unlock()
		return
	}
	delete(ss.activeCIDs, oldCID)
	ss.cidMu.Unlock()

	sh := &s.shards[oldCID[0]&(numSessionShards-1)]
	sh.mu.Lock()
	if sh.byCID[oldCID] == ss {
		delete(sh.byCID, oldCID)
	}
	sh.mu.Unlock()

	if !ss.sess.Closed() {
		s.issueSpareCIDs(ss, 1)
	}
}

func (s *Server) acceptTCPLoop() {
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
				continue
			}
		}
		s.tcpConnsM.Lock()
		select {
		case <-s.stopCh:
			s.tcpConnsM.Unlock()
			_ = conn.Close()
			return
		default:
			s.tcpConns[conn] = struct{}{}
		}
		s.tcpConnsM.Unlock()

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() {
				s.tcpConnsM.Lock()
				delete(s.tcpConns, c)
				s.tcpConnsM.Unlock()
				_ = c.Close()
			}()
			s.handleTCPConn(c)
		}(conn)
	}
}

func (s *Server) handleTCPConn(rawConn net.Conn) {
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	_ = rawConn.SetReadDeadline(time.Now().Add(8 * time.Second))

	hsBody, captured, ok := wire.ReadInitialTLSClientHelloWithCapture(rawConn)
	if !ok {
		s.spliceTCPProbeToOrigin(rawConn, captured)
		return
	}
	parsedCH, validCH := wire.ParseTLS13ClientHello(hsBody)
	if !validCH || len(parsedCH.KeyShare0x11EC) == 0 {
		s.spliceTCPProbeToOrigin(rawConn, captured)
		return
	}

	usersMap := *s.allowedUsers.Load()
	accept, authOK := qcrypto.ServerVerifyAndAccept(
		s.privKey,
		usersMap,
		s.replayFilter,
		parsedCH.ClientRandom,
		parsedCH.SessionID,
		parsedCH.KeyShare0x11EC,
		time.Now().UnixMilli(),
	)
	if !authOK {
		s.spliceTCPProbeToOrigin(rawConn, captured)
		return
	}
	_ = rawConn.SetReadDeadline(time.Time{})

	// Authenticated outer TCP TLS 1.3 fallback session!
	uStats := s.Metrics.User(accept.UserName)
	uStats.Handshakes.Add(1)
	s.Metrics.HandshakesAccepted.Add(1)
	s.Metrics.TCPFallbackSessions.Add(1)
	s.Metrics.ActiveSessions.Add(1)

	var serverCID, clientCID [wire.CIDLen]byte
	_, _ = rand.Read(serverCID[:])
	_, _ = rand.Read(clientCID[:])

	var writeMu sync.Mutex
	shBytes := wire.BuildTLS13ServerHello(accept.ServerRandom, parsedCH.SessionID, accept.ServerKeyShare[:])
	shFlight := wire.BuildTCPServerHandshakeFlight(shBytes)

	writeMu.Lock()
	_ = rawConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, wErr := rawConn.Write(shFlight)
	_ = rawConn.SetWriteDeadline(time.Time{})
	writeMu.Unlock()
	if wErr != nil {
		s.Metrics.ActiveSessions.Add(-1)
		return
	}

	ss := &serverSession{
		serverCID:  serverCID,
		userName:   accept.UserName,
		userStats:  uStats,
		tcpConn:    rawConn,
		activeCIDs: map[[wire.CIDLen]byte]struct{}{serverCID: {}},
		udpFlows:   make(map[uint64]*udpNatFlow),
	}

	sess := transport.NewSession(transport.SessionConfig{
		IsClient:     false,
		PeerDCID:     clientCID,
		ShapingSched: s.shapingSched,
		TargetTxMbps: s.cfg.TxMbps,
		FECMode:      "off", // Outer TCP already guarantees lossless delivery
		FECK:         s.cfg.FECK,
		Tx1RTT:       accept.S2C1RTT,
		Rx1RTT:       accept.C2S1RTT,
		SendUDP: func(pkt []byte) {
			rec := wire.WrapTLSRecord(wire.TLSRecordApplicationData, 0x03, pkt)
			writeMu.Lock()
			_ = rawConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			_, err := rawConn.Write(rec)
			_ = rawConn.SetWriteDeadline(time.Time{})
			writeMu.Unlock()
			if err != nil {
				_ = rawConn.Close()
			}
		},
		OnTrafficBytes: func(tx, rx uint64) {
			if tx > 0 {
				s.Metrics.TotalTxBytes.Add(tx)
				uStats.TxBytes.Add(tx)
			}
			if rx > 0 {
				s.Metrics.TotalRxBytes.Add(rx)
				uStats.RxBytes.Add(rx)
			}
		},
		OnConnectTCP: func(st *transport.ReliableStream, host string, port uint16) {
			s.handleConnectTCP(st, host, port)
		},
		OnUDPDatagram: func(flowID uint64, host string, port uint16, payload []byte) {
			s.handleUDPDatagram(ss, flowID, host, port, payload)
		},
	})
	ss.sess = sess

	sh := &s.shards[serverCID[0]&(numSessionShards-1)]
	sh.mu.Lock()
	sh.byCID[serverCID] = ss
	sh.mu.Unlock()

	sess.PromoteTo1RTT(accept.S2C1RTT, accept.C2S1RTT, true)

	scratch := make([]byte, 4096)
	for {
		_ = rawConn.SetReadDeadline(time.Now().Add(s.sessionIdleTTL))
		ct, rec, err := wire.ReadTLSRecord(rawConn, scratch)
		if err != nil {
			break
		}
		if cap(rec) > cap(scratch) {
			scratch = rec
		}
		if ct == wire.TLSRecordApplicationData && len(rec) >= 1+wire.CIDLen+20 && (rec[0]&0xC0) == 0x40 {
			sess.FeedShortPacket(rec)
		}
	}

	s.unregisterAndTeardown(ss)
}

// spliceTCPProbeToOrigin transparently splices unauthorized TCP probes (HTTPS scanners, curl, Nmap, HTTP GET)
// byte-for-byte to `masquerade_upstream` so active probes observe the exact real upstream certificate & HTTP stack.
func (s *Server) spliceTCPProbeToOrigin(clientConn net.Conn, initialBytes []byte) {
	s.Metrics.ProbesMasqueraded.Add(1)
	s.Metrics.TCPProbesMasqueraded.Add(1)

	upConn, err := net.DialTimeout("tcp", s.cfg.MasqueradeUpstream, 5*time.Second)
	if err != nil {
		return
	}
	defer func() { _ = upConn.Close() }()

	_ = clientConn.SetDeadline(time.Now().Add(20 * time.Second))
	_ = upConn.SetDeadline(time.Now().Add(20 * time.Second))

	if len(initialBytes) > 0 {
		if _, err := upConn.Write(initialBytes); err != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, clientConn)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (s *Server) handleConnectTCP(stream *transport.ReliableStream, host string, port uint16) {
	ctx, cancel := context.WithTimeout(context.Background(), s.dialTimeout)
	targetAP, err := s.acl.ResolveAndVerify(ctx, host, port)
	if err != nil {
		cancel()
		if errors.Is(err, ErrACLBlocked) {
			s.Metrics.ACLBlockedTotal.Add(1)
		}
		_ = stream.Close()
		return
	}

	dialer := net.Dialer{
		Timeout:   s.dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", targetAP.String())
	cancel()
	if err != nil {
		_ = stream.Close()
		return
	}
	tcpConn, _ := rawConn.(*net.TCPConn)
	if tcpConn != nil {
		_ = tcpConn.SetNoDelay(true)
	}

	s.Metrics.ActiveTCPStreams.Add(1)
	defer func() {
		s.Metrics.ActiveTCPStreams.Add(-1)
		_ = rawConn.Close()
		_ = stream.Close()
	}()

	if err := stream.SendSynOK(); err != nil {
		return
	}

	var pipeWG sync.WaitGroup
	pipeWG.Add(2)

	go func() {
		defer pipeWG.Done()
		bufPtr := bufpool.GetStream()
		defer bufpool.PutStream(bufPtr)
		_, _ = io.CopyBuffer(rawConn, stream, *bufPtr)
		if tcpConn != nil {
			_ = tcpConn.CloseWrite()
		}
	}()

	go func() {
		defer pipeWG.Done()
		bufPtr := bufpool.GetStream()
		defer bufpool.PutStream(bufPtr)
		_, _ = io.CopyBuffer(stream, rawConn, *bufPtr)
		_ = stream.CloseWrite()
	}()

	pipeWG.Wait()
}

func (s *Server) handleUDPDatagram(ss *serverSession, flowID uint64, host string, port uint16, payload []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	targetAP, err := s.acl.ResolveAndVerify(ctx, host, port)
	cancel()
	if err != nil {
		if errors.Is(err, ErrACLBlocked) {
			s.Metrics.ACLBlockedTotal.Add(1)
		}
		return
	}

	ss.flowsMu.RLock()
	flow := ss.udpFlows[flowID]
	ss.flowsMu.RUnlock()

	if flow == nil || flow.closed.Load() {
		ss.flowsMu.Lock()
		flow = ss.udpFlows[flowID]
		if flow == nil || flow.closed.Load() {
			netFam := "udp4"
			if targetAP.Addr().Is6() {
				netFam = "udp6"
			}
			uConn, err := net.ListenUDP(netFam, nil)
			if err != nil {
				ss.flowsMu.Unlock()
				return
			}
			flow = &udpNatFlow{conn: uConn}
			flow.lastActiveNs.Store(time.Now().UnixNano())
			ss.udpFlows[flowID] = flow
			s.Metrics.ActiveUDPFlows.Add(1)
			go s.pumpUDPFlowBack(ss, flowID, flow)
		}
		ss.flowsMu.Unlock()
	}

	flow.lastActiveNs.Store(time.Now().UnixNano())
	_, _ = flow.conn.WriteToUDPAddrPort(payload, targetAP)
}

func (s *Server) pumpUDPFlowBack(ss *serverSession, flowID uint64, flow *udpNatFlow) {
	bufPtr := bufpool.GetLargeUDP()
	defer bufpool.PutLargeUDP(bufPtr)
	buf := *bufPtr

	for {
		_ = flow.conn.SetReadDeadline(time.Now().Add(s.udpFlowIdleTTL))
		n, srcAP, err := flow.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			break
		}
		if ss.sess.Closed() {
			break
		}
		flow.lastActiveNs.Store(time.Now().UnixNano())
		ss.sess.SendUDPDatagram(flowID, srcAP.Addr().Unmap().String(), srcAP.Port(), buf[:n])
	}

	if flow.closed.CompareAndSwap(false, true) {
		_ = flow.conn.Close()
		s.Metrics.ActiveUDPFlows.Add(-1)
	}
	ss.flowsMu.Lock()
	if ss.udpFlows[flowID] == flow {
		delete(ss.udpFlows, flowID)
	}
	ss.flowsMu.Unlock()
}

func (s *Server) gcLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			for i := range s.pendingShards {
				psh := &s.pendingShards[i]
				psh.mu.Lock()
				for cid, p := range psh.items {
					if now.Sub(p.createdAt) > 6*time.Second {
						delete(psh.items, cid)
					}
				}
				psh.mu.Unlock()
			}

			expired := make(map[*serverSession]struct{})
			for i := range s.shards {
				sh := &s.shards[i]
				sh.mu.RLock()
				for _, ss := range sh.byCID {
					if ss.sess.Closed() || now.Sub(ss.sess.LastActive()) > s.sessionIdleTTL {
						expired[ss] = struct{}{}
					}
				}
				sh.mu.RUnlock()
			}

			for ss := range expired {
				s.unregisterAndTeardown(ss)
			}

			s.masquerade.SweepIdle(now)
		}
	}
}

func (s *Server) unregisterAndTeardown(ss *serverSession) {
	ss.cidMu.Lock()
	cids := make([][wire.CIDLen]byte, 0, len(ss.activeCIDs)+1)
	cids = append(cids, ss.serverCID)
	for cid := range ss.activeCIDs {
		cids = append(cids, cid)
	}
	clear(ss.activeCIDs)
	ss.cidMu.Unlock()

	for _, cid := range cids {
		sh := &s.shards[cid[0]&(numSessionShards-1)]
		sh.mu.Lock()
		if sh.byCID[cid] == ss {
			delete(sh.byCID, cid)
		}
		sh.mu.Unlock()
	}

	ss.closeOnce.Do(func() {
		ss.sess.Close(false)
		if ss.tcpConn != nil {
			_ = ss.tcpConn.Close()
		}
		s.Metrics.ActiveSessions.Add(-1)

		ss.flowsMu.Lock()
		flows := make([]*udpNatFlow, 0, len(ss.udpFlows))
		for _, f := range ss.udpFlows {
			flows = append(flows, f)
		}
		clear(ss.udpFlows)
		ss.flowsMu.Unlock()

		for _, f := range flows {
			if f.closed.CompareAndSwap(false, true) {
				_ = f.conn.Close()
				s.Metrics.ActiveUDPFlows.Add(-1)
			}
		}
	})
}

// Close gracefully drains the admin server, TCP/UDP listeners, probe relays, and active sessions.
func (s *Server) Close() error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		ShutdownAdminServer(s.adminSrv)
		if s.tcpLn != nil {
			_ = s.tcpLn.Close()
		}
		s.tcpConnsM.Lock()
		for tc := range s.tcpConns {
			_ = tc.Close()
		}
		s.tcpConnsM.Unlock()

		for _, c := range s.udpConns {
			_ = c.Close()
		}
		s.masquerade.CloseAll()

		allSessions := make(map[*serverSession]struct{})
		for i := range s.shards {
			sh := &s.shards[i]
			sh.mu.Lock()
			for _, ss := range sh.byCID {
				allSessions[ss] = struct{}{}
			}
			clear(sh.byCID)
			sh.mu.Unlock()
		}
		for ss := range allSessions {
			s.unregisterAndTeardown(ss)
		}
		s.wg.Wait()
	})
	return nil
}
