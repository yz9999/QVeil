// Package client implements the companion pure-Go QVeil tunnel client exposing a unified
// RFC 1928 SOCKS5 proxy (`CONNECT` + `UDP ASSOCIATE`) with zero-drop dynamic UDP Port Hopping.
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

const hopOldSocketDrainDuration = 3 * time.Second

type socksUDPRelay struct {
	flowID       uint64
	conn         *net.UDPConn
	localAppAddr atomic.Pointer[net.UDPAddr]
	closed       atomic.Bool
}

// Client manages a persistent multiplexed PQ-H3 session (with dynamic Port Hopping) and local SOCKS5 listener.
type Client struct {
	cfg          *config.ClientConfig
	logger       *slog.Logger
	serverHost   string
	basePort     uint16
	hopPool      *config.PortHopPool
	hopMinMs     int
	hopMaxMs     int
	serverPubKey [32]byte
	shortID      [8]byte
	shapingSched *wire.ShapingSchedule

	socksLn *net.TCPListener

	sessMu          sync.Mutex
	activeUDP       atomic.Pointer[net.UDPConn]
	currentDstPort  atomic.Uint32
	hopCount        atomic.Uint64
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

// New constructs a validated QVeil Go Client with optional dynamic Port Hopping.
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
func (c *Client) HopCount() uint64 {
	return c.hopCount.Load()
}

// Start establishes the warm PQ-H3 session and starts accepting SOCKS5 TCP & UDP Associate requests.
func (c *Client) Start() error {
	if _, err := c.ensureSession(); err != nil {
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
		"hop_ports", c.cfg.HopPorts,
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

	c.activeUDP.Store(uConn)
	c.currentDstPort.Store(uint32(initPort))
	c.hsState = hs
	c.srvCryptoChunks = make(map[uint64][]byte, 4)

	sess := transport.NewSession(transport.SessionConfig{
		IsClient:     true,
		PeerDCID:     c.initialDCID,
		ShapingSched: c.shapingSched,
		TargetTxMbps: c.cfg.TxMbps,
		FECMode:      c.cfg.FECMode,
		FECK:         c.cfg.FECK,
		C2S0RTT:      hs.ZeroRTTC2S,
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

// portHopLoop periodically mutates BOTH client local ephemeral UDP port and server destination UDP port
// using QUIC Connection ID migration while draining the old socket for 3s to prevent packet drops.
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

		// 2. Atomically switch outbound packets to the new 4-tuple & notify server immediately via PING
		oldConn := c.activeUDP.Swap(newConn)
		c.currentDstPort.Store(uint32(nextPort))
		c.hopCount.Add(1)
		sess.SendPing()

		c.logger.Debug("performed seamless UDP port hop", "old_dst_port", curPort, "new_dst_port", nextPort)

		// 3. Keep old socket open briefly to drain in-flight return packets without loss
		if oldConn != nil && oldConn != newConn {
			time.AfterFunc(hopOldSocketDrainDuration, func() {
				c.closeTrackedUDP(oldConn)
			})
		}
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
	sess, err := c.ensureSession()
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
	if _, err := c.ensureSession(); err != nil {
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
		sess, err := c.ensureSession()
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

// Close stops the SOCKS5 listener, active UDP relays, port-hopping sockets, and tunnel session.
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
