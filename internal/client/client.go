// Package client implements the companion pure-Go QVeil tunnel client exposing a unified
// RFC 1928 SOCKS5 proxy (`CONNECT` + `UDP ASSOCIATE`) with zero-drop Port+DCID Hopping
// and automatic outer UDP (HTTP/3) -> TCP (TLS 1.3) anti-blocking fallback.
package client

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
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
	hopOldSocketDrainDuration    = 3 * time.Second
	defaultUDPHandshakeTimeoutMs = 1600
)

type socksUDPRelay struct {
	flowID       uint64
	conn         *net.UDPConn
	localAppAddr atomic.Pointer[net.UDPAddr]
	closed       atomic.Bool
}

// Client manages a persistent multiplexed PQ-H3/TLS13 session and local SOCKS5 listener.
type Client struct {
	cfg          *config.ClientConfig
	logger       *slog.Logger
	serverHost   string
	basePort     uint16
	transportMod string
	udpTimeout   time.Duration
	hopPool      *config.PortHopPool
	hopMinMs     int
	hopMaxMs     int
	serverPubKey [32]byte
	shortID      [8]byte
	shapingSched *wire.ShapingSchedule

	socksLn *net.TCPListener

	sessMu          sync.Mutex
	activeUDP       atomic.Pointer[net.UDPConn]
	activeTCP       atomic.Pointer[net.TCPConn]
	tcpWriteMu      sync.Mutex
	activeMode      atomic.Value // string: "udp" or "tcp"
	currentDstPort  atomic.Uint32
	hopCount        atomic.Uint64
	dcidRotations   atomic.Uint64
	tcpFallbacks    atomic.Uint64
	allConnsMu      sync.Mutex
	openUDPConns    map[*net.UDPConn]struct{}
	sess            *transport.Session
	hsState         *qcrypto.ClientHandshakeState
	initialDCID     [wire.CIDLen]byte
	clientSCID      [wire.CIDLen]byte
	srvCryptoChunks map[uint64][]byte

	nextFlowID atomic.Uint64
	relaysMu   sync.RWMutex
	udpRelays  map[uint64]*socksUDPRelay

	wg       sync.WaitGroup
	stopOnce sync.Once
	stopCh   chan struct{}
}

// New constructs a validated QVeil Go Client with Port+DCID Hopping and Dual-Stack Fallback.
func New(cfg *config.ClientConfig, logger *slog.Logger) (*Client, error) {
	if logger == nil {
		logger = slog.Default()
	}
	pkSlice, err := config.DecodeKey32(cfg.PublicKey)
	if err != nil {
		return nil, err
	}
	sid, err := config.DecodeShortID(cfg.ShortID)
	if err != nil {
		return nil, err
	}
	host, portStr, err := net.SplitHostPort(cfg.Server)
	if err != nil {
		return nil, err
	}
	basePortInt, err := strconv.Atoi(portStr)
	if err != nil || basePortInt <= 0 || basePortInt > 65535 {
		return nil, errors.New("invalid server port")
	}

	mode, err := config.NormalizeTransportMode(cfg.TransportMode)
	if err != nil {
		return nil, err
	}

	var hopPool *config.PortHopPool
	if cfg.HopPorts != "" {
		hopPool, err = config.ParsePortHopSpec(cfg.HopPorts)
		if err != nil {
			return nil, err
		}
		if hopPool != nil {
			hopPool.AddSinglePort(uint16(basePortInt))
		}
	}

	hopMin := cfg.HopMinMs
	hopMax := cfg.HopMaxMs
	if hopMin <= 0 {
		hopMin = 15000
	}
	if hopMax < hopMin {
		hopMax = max(hopMin, 40000)
	}

	udpWaitMs := cfg.UDPHandshakeTimeoutMs
	if udpWaitMs <= 0 {
		udpWaitMs = defaultUDPHandshakeTimeoutMs
	}

	if cfg.ShapingScheme == "" {
		cfg.ShapingScheme = config.DefaultShapingScheme
	}
	if cfg.SocksListen == "" {
		cfg.SocksListen = "127.0.0.1:1080"
	}
	if cfg.SNI == "" {
		cfg.SNI = "www.cloudflare.com"
	}
	if cfg.FECK < 2 || cfg.FECK > 16 {
		cfg.FECK = 4
	}

	c := &Client{
		cfg:          cfg,
		logger:       logger,
		serverHost:   host,
		basePort:     uint16(basePortInt),
		transportMod: mode,
		udpTimeout:   time.Duration(udpWaitMs) * time.Millisecond,
		hopPool:      hopPool,
		hopMinMs:     hopMin,
		hopMaxMs:     hopMax,
		shortID:      sid,
		shapingSched: wire.ParseShapingSchedule(cfg.ShapingScheme),
		openUDPConns: make(map[*net.UDPConn]struct{}, 4),
		udpRelays:    make(map[uint64]*socksUDPRelay),
		stopCh:       make(chan struct{}),
	}
	copy(c.serverPubKey[:], pkSlice)
	c.activeMode.Store("udp")
	c.nextFlowID.Store(1)
	return c, nil
}

// BoundSocksAddr returns the local TCP address of the bound SOCKS5 server.
func (c *Client) BoundSocksAddr() *net.TCPAddr {
	if c.socksLn == nil {
		return nil
	}
	return c.socksLn.Addr().(*net.TCPAddr)
}

// HopCount returns the total number of completed dynamic UDP port hops.
func (c *Client) HopCount() uint64 { return c.hopCount.Load() }

// DCIDRotationCount returns the total number of unlinkable outer `DCID` rotations performed across hops.
func (c *Client) DCIDRotationCount() uint64 { return c.dcidRotations.Load() }

// TCPFallbackCount returns how many times the client seamlessly fell back to outer TCP TLS 1.3.
func (c *Client) TCPFallbackCount() uint64 { return c.tcpFallbacks.Load() }

// ActiveTransport returns the currently active outer carrier (`"udp"` or `"tcp"`).
func (c *Client) ActiveTransport() string {
	if v, ok := c.activeMode.Load().(string); ok {
		return v
	}
	return "udp"
}

// Start establishes the warm session and starts accepting SOCKS5 TCP & UDP Associate requests.
func (c *Client) Start() error {
	if _, err := c.ensureSession(); err != nil && c.transportMod != "auto" {
		return err
	}
	taddr, err := net.ResolveTCPAddr("tcp", c.cfg.SocksListen)
	if err != nil {
		return err
	}
	ln, err := net.ListenTCP("tcp", taddr)
	if err != nil {
		return err
	}
	c.socksLn = ln

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.acceptSocksLoop()
	}()

	c.logger.Info(
		"QVeil Go SOCKS5 client started",
		"socks5", ln.Addr().String(),
		"server", c.cfg.Server,
		"mode", c.transportMod,
		"hop_ports", c.cfg.HopPorts,
		"strict_1rtt_pq", !c.cfg.Enable0RTT,
		"sni", c.cfg.SNI,
	)
	return nil
}

func (c *Client) dialServerPort(port uint16) (*net.UDPConn, error) {
	srvAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(c.serverHost, strconv.Itoa(int(port))))
	if err != nil {
		return nil, err
	}
	uConn, err := net.DialUDP("udp", nil, srvAddr)
	if err != nil {
		return nil, err
	}
	_ = uConn.SetReadBuffer(8 * 1024 * 1024)
	_ = uConn.SetWriteBuffer(8 * 1024 * 1024)

	c.allConnsMu.Lock()
	select {
	case <-c.stopCh:
		c.allConnsMu.Unlock()
		_ = uConn.Close()
		return nil, errors.New("client closing")
	default:
		c.openUDPConns[uConn] = struct{}{}
	}
	c.allConnsMu.Unlock()
	return uConn, nil
}

func (c *Client) closeTrackedUDP(uConn *net.UDPConn) {
	if uConn == nil {
		return
	}
	c.allConnsMu.Lock()
	delete(c.openUDPConns, uConn)
	c.allConnsMu.Unlock()
	_ = uConn.Close()
}

func (c *Client) ensureSession() (*transport.Session, error) {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()

	if c.sess != nil && !c.sess.Closed() {
		return c.sess, nil
	}
	if c.transportMod == "tcp" {
		return c.establishTCPSessionLocked()
	}
	return c.establishUDPSessionLocked()
}

// ensureReadySession returns an active session, automatically switching to outer TCP TLS 1.3
// if `mode == "auto"` and UDP QUIC handshake is blocked by the network.
func (c *Client) ensureReadySession() (*transport.Session, error) {
	sess, err := c.ensureSession()
	if err != nil {
		if c.transportMod == "auto" {
			return c.fallbackToTCP(nil)
		}
		return nil, err
	}

	select {
	case <-sess.HandshakeReady():
		return sess, nil
	default:
	}

	if c.transportMod == "udp" && c.cfg.Enable0RTT {
		return sess, nil
	}

	timer := time.NewTimer(c.udpTimeout)
	defer timer.Stop()

	select {
	case <-c.stopCh:
		return nil, errors.New("client closing")
	case <-sess.HandshakeReady():
		return sess, nil
	case <-timer.C:
		if c.transportMod == "auto" {
			return c.fallbackToTCP(sess)
		}
		return sess, nil
	}
}

func (c *Client) fallbackToTCP(stalledUDP *transport.Session) (*transport.Session, error) {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()

	if c.sess != nil && !c.sess.Closed() && c.sess != stalledUDP {
		select {
		case <-c.sess.HandshakeReady():
			return c.sess, nil
		default:
		}
	}
	if c.sess == stalledUDP && stalledUDP != nil {
		select {
		case <-stalledUDP.HandshakeReady():
			return stalledUDP, nil
		default:
			stalledUDP.Close(false)
			c.sess = nil
		}
	}

	c.logger.Warn("UDP HTTP/3 handshake timed out; falling back to same-port TCP TLS 1.3 tunnel", "server", c.cfg.Server)
	sess, err := c.establishTCPSessionLocked()
	if err == nil {
		c.tcpFallbacks.Add(1)
	}
	return sess, err
}

func (c *Client) establishUDPSessionLocked() (*transport.Session, error) {
	initPort := c.basePort
	if c.hopPool != nil {
		initPort = c.hopPool.PickRandom(0)
	}
	uConn, err := c.dialServerPort(initPort)
	if err != nil {
		return nil, err
	}

	if _, err := rand.Read(c.initialDCID[:]); err != nil {
		c.closeTrackedUDP(uConn)
		return nil, err
	}
	if _, err := rand.Read(c.clientSCID[:]); err != nil {
		c.closeTrackedUDP(uConn)
		return nil, err
	}
	hs, err := qcrypto.InitiateClientHandshake(c.serverPubKey, c.shortID, time.Now().UnixMilli())
	if err != nil {
		c.closeTrackedUDP(uConn)
		return nil, err
	}

	c.activeMode.Store("udp")
	c.activeUDP.Store(uConn)
	c.currentDstPort.Store(uint32(initPort))
	c.hsState = hs
	c.srvCryptoChunks = make(map[uint64][]byte, 4)

	var zeroSuite *qcrypto.TrafficCipherSuite
	if c.cfg.Enable0RTT {
		zeroSuite = hs.ZeroRTTC2S
	}

	sess := transport.NewSession(transport.SessionConfig{
		IsClient:     true,
		PeerDCID:     c.initialDCID,
		ShapingSched: c.shapingSched,
		TargetTxMbps: c.cfg.TxMbps,
		FECMode:      c.cfg.FECMode,
		FECK:         c.cfg.FECK,
		C2S0RTT:      zeroSuite,
		SendUDP: func(pkt []byte) {
			if active := c.activeUDP.Load(); active != nil {
				_, _ = active.Write(pkt)
			}
		},
		OnUDPDatagram: func(flowID uint64, srcHost string, srcPort uint16, payload []byte) {
			c.deliverUDPFromTunnel(flowID, srcHost, srcPort, payload)
		},
	})
	c.sess = sess

	c.emitInitialFlightLocked()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.tunnelReadLoop(uConn, sess)
	}()

	go c.initialRetransmitGuard(sess)

	if c.hopPool != nil {
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			c.portHopLoop(sess)
		}()
	}
	return sess, nil
}

func (c *Client) establishTCPSessionLocked() (*transport.Session, error) {
	targetAddr := net.JoinHostPort(c.serverHost, strconv.Itoa(int(c.basePort)))
	dialer := net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	rawConn, err := dialer.Dial("tcp", targetAddr)
	if err != nil {
		return nil, err
	}
	tcpConn := rawConn.(*net.TCPConn)
	_ = tcpConn.SetNoDelay(true)

	var dcid [wire.CIDLen]byte
	_, _ = rand.Read(dcid[:])
	hs, err := qcrypto.InitiateClientHandshake(c.serverPubKey, c.shortID, time.Now().UnixMilli())
	if err != nil {
		_ = tcpConn.Close()
		return nil, err
	}

	// 1. Send Chrome HTTPS (TLS 1.3 TCP h2+http/1.1) ClientHello record
	chBytes := wire.BuildTLS13TCPClientHello(c.cfg.SNI, hs.ClientRandom, hs.SessionIDToken, hs.KeyShare0x11EC[:])
	chRec := wire.WrapTLSRecord(wire.TLSRecordHandshake, 0x01, chBytes)

	_ = tcpConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := tcpConn.Write(chRec); err != nil {
		_ = tcpConn.Close()
		return nil, err
	}

	// 2. Read ServerHello TLS record and finalize X25519MLKEM768 1-RTT keys
	ct, shBody, err := wire.ReadTLSRecord(tcpConn, nil)
	if err != nil || ct != wire.TLSRecordHandshake {
		_ = tcpConn.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("unexpected TLS record type during TCP handshake")
	}
	srvRand, srvKS, valid := wire.ParseTLS13ServerHello(shBody)
	if !valid {
		_ = tcpConn.Close()
		return nil, errors.New("invalid TLS 1.3 ServerHello on TCP fallback")
	}
	c2s, s2c, err := hs.Finalize(srvRand, srvKS)
	if err != nil {
		_ = tcpConn.Close()
		return nil, err
	}

	// 3. Emit authentic Client ChangeCipherSpec + Encrypted Finished TLS 1.3 record
	var finJitter [1]byte
	_, _ = rand.Read(finJitter[:])
	finBody := make([]byte, 64+int(finJitter[0]%24))
	_, _ = rand.Read(finBody)
	finBody[0] &= 0x3F // Distinct from `0x4x` Short-Header ApplicationData frames
	ccsRec := []byte{wire.TLSRecordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01}
	finRec := wire.WrapTLSRecord(wire.TLSRecordApplicationData, 0x03, finBody)
	if _, err := tcpConn.Write(append(ccsRec, finRec...)); err != nil {
		_ = tcpConn.Close()
		return nil, err
	}
	_ = tcpConn.SetDeadline(time.Time{})

	if oldTCP := c.activeTCP.Swap(tcpConn); oldTCP != nil {
		_ = oldTCP.Close()
	}
	c.activeMode.Store("tcp")
	c.hsState = nil

	sess := transport.NewSession(transport.SessionConfig{
		IsClient:     true,
		PeerDCID:     dcid,
		ShapingSched: c.shapingSched,
		TargetTxMbps: c.cfg.TxMbps,
		FECMode:      "off",
		FECK:         c.cfg.FECK,
		Tx1RTT:       c2s,
		Rx1RTT:       s2c,
		SendUDP: func(pkt []byte) {
			tc := c.activeTCP.Load()
			if tc == nil {
				return
			}
			rec := wire.WrapTLSRecord(wire.TLSRecordApplicationData, 0x03, pkt)
			c.tcpWriteMu.Lock()
			_ = tc.SetWriteDeadline(time.Now().Add(10 * time.Second))
			_, wErr := tc.Write(rec)
			_ = tc.SetWriteDeadline(time.Time{})
			c.tcpWriteMu.Unlock()
			if wErr != nil {
				_ = tc.Close()
			}
		},
		OnUDPDatagram: func(flowID uint64, srcHost string, srcPort uint16, payload []byte) {
			c.deliverUDPFromTunnel(flowID, srcHost, srcPort, payload)
		},
	})
	c.sess = sess
	sess.PromoteTo1RTT(c2s, s2c, true)

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.tcpTunnelReadLoop(tcpConn, sess)
	}()

	return sess, nil
}

func (c *Client) tcpTunnelReadLoop(tcpConn *net.TCPConn, sess *transport.Session) {
	scratch := make([]byte, 4096)
	for {
		ct, rec, err := wire.ReadTLSRecord(tcpConn, scratch)
		if err != nil {
			sess.Close(false)
			return
		}
		if cap(rec) > cap(scratch) {
			scratch = rec
		}
		if ct == wire.TLSRecordApplicationData && len(rec) >= 1+wire.CIDLen+20 && (rec[0]&0xC0) == 0x40 {
			sess.FeedShortPacket(rec)
		}
	}
}

// portHopLoop periodically mutates client local UDP port, server destination UDP port, AND outer `DCID`
// simultaneously using RFC 9000 §9.5 unlinkable Connection IDs while draining the old socket cleanly.
func (c *Client) portHopLoop(sess *transport.Session) {
	select {
	case <-c.stopCh:
		return
	case <-sess.HandshakeReady():
	}

	for {
		waitMs := c.hopMinMs
		if c.hopMaxMs > c.hopMinMs {
			waitMs += mathrand.IntN(c.hopMaxMs - c.hopMinMs + 1)
		}
		timer := time.NewTimer(time.Duration(waitMs) * time.Millisecond)
		select {
		case <-c.stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}
		if sess.Closed() {
			return
		}

		curPort := uint16(c.currentDstPort.Load())
		nextPort := c.hopPool.PickRandom(curPort)
		newConn, err := c.dialServerPort(nextPort)
		if err != nil {
			continue
		}

		// 1. Start receive loop on new socket BEFORE switching TX pointer
		c.wg.Add(1)
		go func(uc *net.UDPConn) {
			defer c.wg.Done()
			c.tunnelReadLoop(uc, sess)
		}(newConn)

		// 2. Rotate outer Short-Header DCID to an unlinkable spare CID & switch 4-tuple simultaneously!
		oldCID, _, rotated := sess.RotatePeerDCID()
		if rotated {
			c.dcidRotations.Add(1)
		}

		oldConn := c.activeUDP.Swap(newConn)
		c.currentDstPort.Store(uint32(nextPort))
		c.hopCount.Add(1)
		sess.SendPing()

		c.logger.Debug("performed seamless UDP port+DCID hop",
			"old_dst_port", curPort,
			"new_dst_port", nextPort,
			"dcid_rotated", rotated,
		)

		// 3. Drain old socket briefly, then close old socket and retire old CID to replenish pool
		drainDur := min(hopOldSocketDrainDuration, max(120*time.Millisecond, time.Duration(c.hopMinMs)*2))
		time.AfterFunc(drainDur, func() {
			if oldConn != nil && oldConn != newConn {
				c.closeTrackedUDP(oldConn)
			}
			if rotated {
				sess.SendRetireConnID(oldCID)
			}
		})
	}
}

func (c *Client) emitInitialFlightLocked() {
	uConn := c.activeUDP.Load()
	if c.hsState == nil || uConn == nil {
		return
	}
	chBytes := wire.BuildTLS13ClientHello(
		c.cfg.SNI,
		c.hsState.ClientRandom,
		c.hsState.SessionIDToken,
		c.hsState.KeyShare0x11EC[:],
		c.clientSCID[:],
	)
	const splitAt = 950
	p0, err0 := wire.PackQUICInitialPacket(c.initialDCID[:], c.clientSCID[:], 0, 0, chBytes[:splitAt], c.initialDCID[:], "client in", 1200)
	p1, err1 := wire.PackQUICInitialPacket(c.initialDCID[:], c.clientSCID[:], 1, splitAt, chBytes[splitAt:], c.initialDCID[:], "client in", 1200)
	if err0 == nil {
		_, _ = uConn.Write(p0)
	}
	if err1 == nil {
		_, _ = uConn.Write(p1)
	}
}

func (c *Client) initialRetransmitGuard(target *transport.Session) {
	ticker := time.NewTicker(180 * time.Millisecond)
	defer ticker.Stop()
	for i := 0; i < 6; i++ {
		select {
		case <-c.stopCh:
			return
		case <-target.HandshakeReady():
			return
		case <-ticker.C:
			if target.Closed() {
				return
			}
			c.sessMu.Lock()
			if c.sess == target {
				c.emitInitialFlightLocked()
			}
			c.sessMu.Unlock()
		}
	}
}

func (c *Client) tunnelReadLoop(uConn *net.UDPConn, sess *transport.Session) {
	for {
		bufPtr := bufpool.GetPacket()
		buf := *bufPtr
		n, err := uConn.Read(buf)
		if err != nil {
			bufpool.PutPacket(bufPtr)
			return
		}
		pkt := buf[:n]
		if n > 0 && (pkt[0]&0xC0) == 0x40 {
			sess.FeedShortPacket(pkt)
			bufpool.PutPacket(bufPtr)
			continue
		}
		if wire.IsQUICHandshakePacket(pkt) {
			bufpool.PutPacket(bufPtr)
			continue
		}
		c.handleServerInitialPacket(sess, pkt)
		bufpool.PutPacket(bufPtr)
	}
}

func (c *Client) handleServerInitialPacket(sess *transport.Session, pkt []byte) {
	select {
	case <-sess.HandshakeReady():
		return
	default:
	}

	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	if c.sess != sess || c.hsState == nil {
		return
	}
	unpacked, ok := wire.UnpackQUICInitialPacket(pkt, c.initialDCID[:], "server in")
	if !ok {
		return
	}
	c.srvCryptoChunks[unpacked.CryptoOffset] = unpacked.CryptoData

	var contig []byte
	var cursor uint64
	for {
		piece, exists := c.srvCryptoChunks[cursor]
		if !exists {
			break
		}
		contig = append(contig, piece...)
		cursor += uint64(len(piece))
	}
	if len(contig) < 4 {
		return
	}
	expectedLen := 4 + (int(contig[1])<<16 | int(contig[2])<<8 | int(contig[3]))
	if len(contig) < expectedLen {
		return
	}
	srvRand, srvKS, valid := wire.ParseTLS13ServerHello(contig)
	if !valid {
		return
	}
	c2s, s2c, err := c.hsState.Finalize(srvRand, srvKS)
	if err != nil {
		return
	}

	// Emit authentic QUIC Long-Header `Handshake` (`0xE0`) Client Finished mimic packet (~112B) before 1-RTT
	if uConn := c.activeUDP.Load(); uConn != nil {
		var jb [1]byte
		_, _ = rand.Read(jb[:])
		if hsPkt, hErr := wire.PackQUICHandshakeMimicPacket(c.initialDCID[:], c.clientSCID[:], 0, 96+int(jb[0]%32), c2s); hErr == nil {
			_, _ = uConn.Write(hsPkt)
		}
	}

	sess.PromoteTo1RTT(c2s, s2c, true)
	c.hsState = nil
	clear(c.srvCryptoChunks)
}

func (c *Client) acceptSocksLoop() {
	for {
		conn, err := c.socksLn.AcceptTCP()
		if err != nil {
			select {
			case <-c.stopCh:
				return
			default:
				continue
			}
		}
		_ = conn.SetNoDelay(true)
		go c.handleSocksConn(conn)
	}
}

func (c *Client) handleSocksConn(conn *net.TCPConn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))

	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 {
		return
	}
	methods := make([]byte, int(greet[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[0] != 0x05 {
		return
	}
	cmd := reqHdr[1]
	atyp := reqHdr[3]

	var dstHost string
	switch atyp {
	case wire.ATYPIPv4:
		var ip4 [4]byte
		if _, err := io.ReadFull(conn, ip4[:]); err != nil {
			return
		}
		dstHost = netip.AddrFrom4(ip4).String()
	case wire.ATYPIPv6:
		var ip6 [16]byte
		if _, err := io.ReadFull(conn, ip6[:]); err != nil {
			return
		}
		dstHost = netip.AddrFrom16(ip6).String()
	case wire.ATYPDomain:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return
		}
		dbuf := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(conn, dbuf); err != nil {
			return
		}
		dstHost = string(dbuf)
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	dstPort := binary.BigEndian.Uint16(portBuf[:])
	_ = conn.SetDeadline(time.Time{})

	switch cmd {
	case 0x01:
		c.handleSocksConnect(conn, dstHost, dstPort)
	case 0x03:
		c.handleSocksUDPAssociate(conn)
	default:
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func (c *Client) handleSocksConnect(conn *net.TCPConn, dstHost string, dstPort uint16) {
	sess, err := c.ensureReadySession()
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	var peekBuf [900]byte
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Millisecond))
	nPeek, peekErr := conn.Read(peekBuf[:])
	_ = conn.SetReadDeadline(time.Time{})

	stream, err := sess.OpenStream(dstHost, dstPort, peekBuf[:nPeek])
	if err != nil {
		return
	}
	defer func() { _ = stream.Close() }()

	if peekErr != nil {
		var netErr net.Error
		if !errors.As(peekErr, &netErr) || !netErr.Timeout() {
			_ = stream.CloseWrite()
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		bufPtr := bufpool.GetStream()
		defer bufpool.PutStream(bufPtr)
		_, _ = io.CopyBuffer(stream, conn, *bufPtr)
		_ = stream.CloseWrite()
	}()

	go func() {
		defer wg.Done()
		bufPtr := bufpool.GetStream()
		defer bufpool.PutStream(bufPtr)
		_, _ = io.CopyBuffer(conn, stream, *bufPtr)
		_ = conn.CloseWrite()
	}()

	wg.Wait()
}

func (c *Client) handleSocksUDPAssociate(ctrlConn *net.TCPConn) {
	if _, err := c.ensureReadySession(); err != nil {
		return
	}
	localTCP := ctrlConn.LocalAddr().(*net.TCPAddr)
	uConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: localTCP.IP, Port: 0})
	if err != nil {
		return
	}
	flowID := c.nextFlowID.Add(1) - 1
	relay := &socksUDPRelay{
		flowID: flowID,
		conn:   uConn,
	}
	c.relaysMu.Lock()
	c.udpRelays[flowID] = relay
	c.relaysMu.Unlock()

	defer func() {
		relay.closed.Store(true)
		_ = uConn.Close()
		c.relaysMu.Lock()
		delete(c.udpRelays, flowID)
		c.relaysMu.Unlock()
	}()

	boundUDP := uConn.LocalAddr().(*net.UDPAddr)
	rep := []byte{0x05, 0x00, 0x00}
	ip, _ := netip.AddrFromSlice(boundUDP.IP)
	rep = wire.AppendAddress(rep, ip.Unmap().String(), uint16(boundUDP.Port))
	if _, err := ctrlConn.Write(rep); err != nil {
		return
	}

	go c.pumpSocksUDPToTunnel(relay)

	var sink [128]byte
	for {
		if _, err := ctrlConn.Read(sink[:]); err != nil {
			return
		}
	}
}

func (c *Client) pumpSocksUDPToTunnel(relay *socksUDPRelay) {
	bufPtr := bufpool.GetLargeUDP()
	defer bufpool.PutLargeUDP(bufPtr)
	buf := *bufPtr

	for {
		n, appAddr, err := relay.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 7 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			continue
		}
		addrCopy := *appAddr
		relay.localAppAddr.Store(&addrCopy)

		dstHost, dstPort, off, err := wire.DecodeAddress(buf[:n], 3)
		if err != nil {
			continue
		}
		sess, err := c.ensureReadySession()
		if err != nil {
			continue
		}
		sess.SendUDPDatagram(relay.flowID, dstHost, dstPort, buf[off:n])
	}
}

func (c *Client) deliverUDPFromTunnel(flowID uint64, srcHost string, srcPort uint16, payload []byte) {
	c.relaysMu.RLock()
	relay := c.udpRelays[flowID]
	c.relaysMu.RUnlock()
	if relay == nil || relay.closed.Load() {
		return
	}
	appAddr := relay.localAppAddr.Load()
	if appAddr == nil {
		return
	}
	pkt := make([]byte, 0, 32+len(payload))
	pkt = append(pkt, 0x00, 0x00, 0x00)
	pkt = wire.AppendAddress(pkt, srcHost, srcPort)
	pkt = append(pkt, payload...)
	_, _ = relay.conn.WriteToUDP(pkt, appAddr)
}

// Close stops the SOCKS5 listener, active UDP relays, port-hopping sockets, TCP fallback socket, and tunnel session.
func (c *Client) Close() error {
	c.stopOnce.Do(func() {
		close(c.stopCh)
		if c.socksLn != nil {
			_ = c.socksLn.Close()
		}
		c.relaysMu.Lock()
		for _, r := range c.udpRelays {
			r.closed.Store(true)
			_ = r.conn.Close()
		}
		clear(c.udpRelays)
		c.relaysMu.Unlock()

		c.sessMu.Lock()
		if c.sess != nil {
			c.sess.Close(true)
		}
		c.sessMu.Unlock()

		if tc := c.activeTCP.Swap(nil); tc != nil {
			_ = tc.Close()
		}

		c.allConnsMu.Lock()
		for uc := range c.openUDPConns {
			_ = uc.Close()
		}
		clear(c.openUDPConns)
		c.allConnsMu.Unlock()

		c.wg.Wait()
	})
	return nil
}
