package transport

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"qveil/internal/bufpool"
	qcrypto "qveil/internal/crypto"
	"qveil/internal/wire"
)

const (
	EnvPlain           byte = 0x00
	EnvFECMember       byte = 0x01
	MaxUDPSlice             = 1120
	MaxUnackedSegs          = 256
	maxPending1RTTBlks      = 256
	maxSparePeerCIDs        = 32
	maxConnectInitBytes     = 900
	streamFinLingerTime     = 2 * time.Second
)

var ErrStreamClosed = errors.New("transport: stream closed")

type txSegment struct {
	wireFrame   []byte
	sentAt      time.Time
	retransmits int
	sackedAfter int
}

type rxSegment struct {
	data  []byte
	fin   bool
	synOK bool
}

type pending1RTTItem struct {
	frames []byte
	useFEC bool
}

// ReliableStream implements `io.ReadWriteCloser` over a multiplexed QVeil session with SACK & Vision shaping.
type ReliableStream struct {
	session  *Session
	streamID uint64
	shaper   *wire.StreamShaper

	txMu      sync.Mutex
	txCond    *sync.Cond
	txNextSeq uint64
	txUnacked map[uint64]*txSegment
	localFIN  bool

	rxMu      sync.Mutex
	rxNextSeq uint64
	rxOOO     map[uint64]rxSegment
	rxCh      chan []byte
	rxUnread  []byte
	remoteFIN bool

	connectedOnce sync.Once
	connectedCh   chan struct{}
	closed        atomic.Bool
	closeOnce     sync.Once
	closeCh       chan struct{}
}

func newReliableStream(sess *Session, streamID uint64, sched *wire.ShapingSchedule) *ReliableStream {
	st := &ReliableStream{
		session:     sess,
		streamID:    streamID,
		shaper:      wire.NewStreamShaper(sched),
		txUnacked:   make(map[uint64]*txSegment, 32),
		rxOOO:       make(map[uint64]rxSegment, 32),
		rxCh:        make(chan []byte, 512),
		connectedCh: make(chan struct{}),
		closeCh:     make(chan struct{}),
	}
	st.txCond = sync.NewCond(&st.txMu)
	return st
}

// ID returns the 62-bit stream identifier.
func (st *ReliableStream) ID() uint64 { return st.streamID }

// Connected returns a channel closed once `SYN_OK` arrives from the server.
func (st *ReliableStream) Connected() <-chan struct{} { return st.connectedCh }

func (st *ReliableStream) enqueueConnect(host string, port uint16, initData []byte) []byte {
	var overflow []byte
	if len(initData) > maxConnectInitBytes {
		overflow = initData[maxConnectInitBytes:]
		initData = initData[:maxConnectInitBytes]
	}
	st.txMu.Lock()
	seq := st.txNextSeq
	st.txNextSeq++
	raw := make([]byte, 0, 256+len(initData))
	raw = wire.AppendConnectTCP(raw, st.streamID, host, port, initData)
	raw = wire.PadInnerFrames(raw, 220)
	st.txUnacked[seq] = &txSegment{wireFrame: raw, sentAt: time.Now()}
	st.txMu.Unlock()

	st.session.transmitInnerBlock(raw, true, true)
	return overflow
}

// SendSynOK sends the server's reliable `SYN_OK` confirmation on `seq=0`.
func (st *ReliableStream) SendSynOK() error {
	return st.sendControlOrSlice(nil, 96, false, true)
}

// Write implements `io.Writer`, slicing and padding early TLS handshake records automatically.
func (st *ReliableStream) Write(p []byte) (int, error) {
	if st.closed.Load() {
		return 0, ErrStreamClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	segs := st.shaper.SplitWrite(p)
	for _, seg := range segs {
		if len(seg.Payload) == 0 && seg.TargetMinBytes > 0 {
			decoy := make([]byte, seg.TargetMinBytes)
			st.session.transmitInnerBlock(decoy, false, false)
			continue
		}
		if err := st.sendControlOrSlice(seg.Payload, seg.TargetMinBytes, false, false); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// CloseWrite sends a reliable `FIN` segment while keeping the receive half open (`TCP half-close`).
func (st *ReliableStream) CloseWrite() error {
	st.txMu.Lock()
	if st.localFIN || st.closed.Load() {
		st.txMu.Unlock()
		return nil
	}
	st.localFIN = true
	seq := st.txNextSeq
	st.txNextSeq++
	frame := wire.AppendStreamData(nil, st.streamID, seq, nil, true, false)
	st.txUnacked[seq] = &txSegment{wireFrame: frame, sentAt: time.Now()}
	st.txMu.Unlock()

	st.session.transmitInnerBlock(frame, true, true)
	return nil
}

func (st *ReliableStream) sendControlOrSlice(chunk []byte, targetPad int, fin, synOK bool) error {
	st.txMu.Lock()
	for len(st.txUnacked) >= MaxUnackedSegs && !st.closed.Load() {
		st.txCond.Wait()
	}
	if st.closed.Load() {
		st.txMu.Unlock()
		return ErrStreamClosed
	}
	seq := st.txNextSeq
	st.txNextSeq++
	if fin {
		st.localFIN = true
	}
	capHint := 24 + len(chunk)
	if targetPad > capHint {
		capHint = targetPad
	}
	frame := make([]byte, 0, capHint)
	frame = wire.AppendStreamData(frame, st.streamID, seq, chunk, fin, synOK)
	if targetPad > 0 {
		frame = wire.PadInnerFrames(frame, targetPad)
	}
	st.txUnacked[seq] = &txSegment{wireFrame: frame, sentAt: time.Now()}
	st.txMu.Unlock()

	st.session.transmitInnerBlock(frame, true, true)
	return nil
}

// Read implements `io.Reader` with ordered byte delivery and clean EOF handling.
func (st *ReliableStream) Read(p []byte) (int, error) {
	if len(st.rxUnread) > 0 {
		n := copy(p, st.rxUnread)
		st.rxUnread = st.rxUnread[n:]
		return n, nil
	}
	select {
	case chunk, ok := <-st.rxCh:
		if !ok || chunk == nil {
			return 0, io.EOF
		}
		n := copy(p, chunk)
		if n < len(chunk) {
			st.rxUnread = chunk[n:]
		}
		return n, nil
	case <-st.closeCh:
		select {
		case chunk, ok := <-st.rxCh:
			if ok && chunk != nil {
				n := copy(p, chunk)
				if n < len(chunk) {
					st.rxUnread = chunk[n:]
				}
				return n, nil
			}
		default:
		}
		return 0, io.EOF
	}
}

// Close resets and detaches the stream, lingering briefly if localFIN was sent with unacked segments.
func (st *ReliableStream) Close() error {
	st.txMu.Lock()
	sendRst := !st.localFIN
	if !sendRst && len(st.txUnacked) > 0 && !st.closed.Load() {
		deadline := time.Now().Add(streamFinLingerTime)
		timer := time.AfterFunc(streamFinLingerTime, func() {
			st.txMu.Lock()
			st.txCond.Broadcast()
			st.txMu.Unlock()
		})
		for len(st.txUnacked) > 0 && !st.closed.Load() && time.Now().Before(deadline) {
			st.txCond.Wait()
		}
		timer.Stop()
	}
	st.txMu.Unlock()
	st.closeInternal(0, sendRst)
	return nil
}

func (st *ReliableStream) closeInternal(errCode uint64, sendRst bool) {
	st.closeOnce.Do(func() {
		st.closed.Store(true)
		close(st.closeCh)
		st.connectedOnce.Do(func() { close(st.connectedCh) })

		st.txMu.Lock()
		clear(st.txUnacked)
		st.txCond.Broadcast()
		st.txMu.Unlock()

		if sendRst {
			rst := wire.AppendStreamRst(nil, st.streamID, errCode)
			st.session.transmitInnerBlock(rst, false, false)
		}
		st.session.removeStream(st.streamID)
	})
}

func (st *ReliableStream) onRxConnectSeq0(initData []byte) {
	st.rxMu.Lock()
	if st.rxNextSeq == 0 {
		st.rxNextSeq = 1
		if len(initData) > 0 {
			st.pushRxDataLocked(initData)
		}
		st.drainOOOLocked()
	}
	cum, mask := st.ackStateLocked()
	st.rxMu.Unlock()
	st.emitAck(cum, mask)
}

func (st *ReliableStream) onRxData(seq uint64, flags byte, data []byte) {
	if st.closed.Load() {
		return
	}
	synOK := (flags & wire.StreamFlagSynOK) != 0
	fin := (flags & wire.StreamFlagFIN) != 0
	if synOK {
		st.connectedOnce.Do(func() { close(st.connectedCh) })
	}

	st.rxMu.Lock()
	if seq >= st.rxNextSeq {
		if _, dup := st.rxOOO[seq]; !dup {
			st.rxOOO[seq] = rxSegment{data: data, fin: fin, synOK: synOK}
		}
		st.drainOOOLocked()
	}
	cum, mask := st.ackStateLocked()
	st.rxMu.Unlock()
	st.emitAck(cum, mask)
}

func (st *ReliableStream) drainOOOLocked() {
	for {
		seg, ok := st.rxOOO[st.rxNextSeq]
		if !ok {
			break
		}
		delete(st.rxOOO, st.rxNextSeq)
		st.rxNextSeq++
		if seg.synOK {
			st.connectedOnce.Do(func() { close(st.connectedCh) })
		}
		if len(seg.data) > 0 {
			st.pushRxDataLocked(seg.data)
		}
		if seg.fin && !st.remoteFIN {
			st.remoteFIN = true
			st.pushRxDataLocked(nil)
		}
	}
}

func (st *ReliableStream) pushRxDataLocked(chunk []byte) {
	select {
	case st.rxCh <- chunk:
	case <-st.closeCh:
	}
}

func (st *ReliableStream) ackStateLocked() (uint64, uint32) {
	var mask uint32
	for bit := uint64(0); bit < 32; bit++ {
		if _, ok := st.rxOOO[st.rxNextSeq+1+bit]; ok {
			mask |= 1 << bit
		}
	}
	return st.rxNextSeq, mask
}

func (st *ReliableStream) emitAck(cumSeq uint64, sackMask uint32) {
	var buf [24]byte
	ack := wire.AppendStreamAck(buf[:0], st.streamID, cumSeq, sackMask)
	st.session.transmitInnerBlock(ack, false, false)
}

func (st *ReliableStream) onRxAck(cumSeq uint64, sackMask uint32) {
	now := time.Now()
	var fastRetx [][]byte

	st.txMu.Lock()
	var highestAcked int64 = -1
	for seq, seg := range st.txUnacked {
		acked := seq < cumSeq
		if !acked && seq > cumSeq && seq <= cumSeq+32 {
			bit := seq - cumSeq - 1
			acked = (sackMask & (1 << bit)) != 0
		}
		if acked {
			elapsed := now.Sub(seg.sentAt)
			if seg.retransmits == 0 {
				st.session.cc.OnRTTSample(float64(elapsed) / float64(time.Millisecond))
			}
			st.session.cc.OnPacketOutcome(len(seg.wireFrame), false, elapsed)
			delete(st.txUnacked, seq)
			if int64(seq) > highestAcked {
				highestAcked = int64(seq)
			}
		}
	}
	if highestAcked >= 0 {
		for seq, seg := range st.txUnacked {
			if int64(seq) < highestAcked {
				seg.sackedAfter++
				if seg.sackedAfter >= 2 && now.Sub(seg.sentAt) > 8*time.Millisecond {
					seg.sentAt = now
					seg.retransmits++
					seg.sackedAfter = 0
					st.session.cc.OnPacketOutcome(0, true, 0)
					fastRetx = append(fastRetx, seg.wireFrame)
				}
			}
		}
	}
	if len(st.txUnacked) < MaxUnackedSegs/2 {
		st.txCond.Broadcast()
	}
	st.txMu.Unlock()

	for _, raw := range fastRetx {
		st.session.transmitInnerBlock(raw, false, true)
	}
}

func (st *ReliableStream) resetSentTimestamps(now time.Time) {
	st.txMu.Lock()
	for _, seg := range st.txUnacked {
		seg.sentAt = now
	}
	st.txMu.Unlock()
}

func (st *ReliableStream) collectExpiredRTO(now time.Time, baseRTO time.Duration, dst [][]byte) [][]byte {
	st.txMu.Lock()
	defer st.txMu.Unlock()
	for _, seg := range st.txUnacked {
		mult := math.Pow(1.4, float64(seg.retransmits))
		if mult > 8.0 {
			mult = 8.0
		}
		deadline := time.Duration(float64(baseRTO) * mult)
		if now.Sub(seg.sentAt) >= deadline {
			seg.sentAt = now
			seg.retransmits++
			st.session.cc.OnPacketOutcome(0, true, 0)
			dst = append(dst, seg.wireFrame)
		}
	}
	return dst
}

type udpFragKey struct {
	flowID uint64
	fragID uint16
}

type udpFragBucket struct {
	createdAt time.Time
	total     uint8
	parts     [64][]byte
	got       uint8
}

// SessionConfig configures a client or server QVeil multiplexed session.
type SessionConfig struct {
	IsClient       bool
	PeerDCID       [wire.CIDLen]byte
	SendUDP        func(pkt []byte)
	OnTrafficBytes func(txBytes, rxBytes uint64)
	OnRetireConnID func(cid [wire.CIDLen]byte)
	C2S0RTT        *qcrypto.TrafficCipherSuite
	Tx1RTT         *qcrypto.TrafficCipherSuite
	Rx1RTT         *qcrypto.TrafficCipherSuite
	OnConnectTCP   func(st *ReliableStream, host string, port uint16)
	OnUDPDatagram  func(flowID uint64, host string, port uint16, payload []byte)
	ShapingSched   *wire.ShapingSchedule
	TargetTxMbps   float64
	FECMode        string
	FECK           int
}

// Session multiplexes reliable TCP streams and unreliable UDP datagrams over QUIC Short-Header 1-RTT packets.
type Session struct {
	cfg      SessionConfig
	cc       *CongestionController
	fecEnc   *FECEncoder
	fecDec   *FECDecoder
	fecTimer *time.Timer
	fecMu    sync.Mutex

	peerDCIDBits  atomic.Uint64
	spareMu       sync.Mutex
	sparePeerCIDs [][wire.CIDLen]byte
	seenCIDSeq    map[uint64]struct{}

	suiteMu     sync.RWMutex
	c2s0RTT     *qcrypto.TrafficCipherSuite
	tx1RTT      *qcrypto.TrafficCipherSuite
	rx1RTT      *qcrypto.TrafficCipherSuite
	pending1RTT []pending1RTTItem

	hsReadyOnce sync.Once
	hsReadyCh   chan struct{}

	txPktNum       atomic.Uint32
	nextStreamID   atomic.Uint64
	fragSeq        atomic.Uint32
	lastActiveNano atomic.Int64

	streamsMu sync.RWMutex
	streams   map[uint64]*ReliableStream

	fragMu  sync.Mutex
	udpFrag map[udpFragKey]*udpFragBucket

	closed    atomic.Bool
	closeOnce sync.Once
	stopCh    chan struct{}
}

// NewSession constructs and starts background RTO/keepalive maintenance for a QVeil session.
func NewSession(cfg SessionConfig) *Session {
	if cfg.ShapingSched == nil {
		cfg.ShapingSched = wire.ParseShapingSchedule("")
	}
	s := &Session{
		cfg:        cfg,
		cc:         NewCongestionController(cfg.TargetTxMbps),
		fecEnc:     NewFECEncoder(cfg.FECK),
		fecDec:     NewFECDecoder(),
		seenCIDSeq: make(map[uint64]struct{}, 16),
		c2s0RTT:    cfg.C2S0RTT,
		tx1RTT:     cfg.Tx1RTT,
		rx1RTT:     cfg.Rx1RTT,
		hsReadyCh:  make(chan struct{}),
		streams:    make(map[uint64]*ReliableStream, 16),
		udpFrag:    make(map[udpFragKey]*udpFragBucket),
		stopCh:     make(chan struct{}),
	}
	s.peerDCIDBits.Store(binary.BigEndian.Uint64(cfg.PeerDCID[:]))
	s.txPktNum.Store(1)
	if cfg.IsClient {
		s.nextStreamID.Store(1)
	} else {
		s.nextStreamID.Store(2)
	}
	s.lastActiveNano.Store(time.Now().UnixNano())
	if cfg.Tx1RTT != nil && cfg.Rx1RTT != nil {
		s.hsReadyOnce.Do(func() { close(s.hsReadyCh) })
	}
	go s.maintenanceLoop()
	return s
}

// HandshakeReady returns a channel closed once 1-RTT post-quantum keys are installed.
func (s *Session) HandshakeReady() <-chan struct{} { return s.hsReadyCh }

// Closed reports whether the session has been terminated.
func (s *Session) Closed() bool { return s.closed.Load() }

// LastActive returns the timestamp of the most recent valid inbound packet.
func (s *Session) LastActive() time.Time { return time.Unix(0, s.lastActiveNano.Load()) }

// FECRecovered returns the count of packets recovered via 0-RTT FEC on this session.
func (s *Session) FECRecovered() uint64 { return s.fecDec.RecoveredPackets() }

// CurrentPeerDCID returns the currently active outbound 8-byte Destination Connection ID.
func (s *Session) CurrentPeerDCID() [wire.CIDLen]byte {
	var out [wire.CIDLen]byte
	binary.BigEndian.PutUint64(out[:], s.peerDCIDBits.Load())
	return out
}

// SpareCIDCount returns the number of unused unlinkable peer Connection IDs currently buffered.
func (s *Session) SpareCIDCount() int {
	s.spareMu.Lock()
	defer s.spareMu.Unlock()
	return len(s.sparePeerCIDs)
}

// SendNewConnID transmits an encrypted RFC 9000 §9.5 `FTNewConnID` token to the client so future
// port hops can simultaneously switch to an unlinkable outer `DCID`.
func (s *Session) SendNewConnID(seq uint64, cid [wire.CIDLen]byte) {
	if s.closed.Load() {
		return
	}
	var buf [20]byte
	fr := wire.AppendNewConnID(buf[:0], seq, cid)
	s.transmitInnerBlock(fr, false, false)
}

// RotatePeerDCID switches outbound Short-Header packets to a fresh unlinkable Connection ID from the spare pool.
func (s *Session) RotatePeerDCID() (oldCID, newCID [wire.CIDLen]byte, rotated bool) {
	s.spareMu.Lock()
	if len(s.sparePeerCIDs) == 0 {
		s.spareMu.Unlock()
		return oldCID, newCID, false
	}
	newCID = s.sparePeerCIDs[0]
	copy(s.sparePeerCIDs, s.sparePeerCIDs[1:])
	s.sparePeerCIDs = s.sparePeerCIDs[:len(s.sparePeerCIDs)-1]
	s.spareMu.Unlock()

	newBits := binary.BigEndian.Uint64(newCID[:])
	oldBits := s.peerDCIDBits.Swap(newBits)
	binary.BigEndian.PutUint64(oldCID[:], oldBits)
	return oldCID, newCID, oldCID != newCID
}

// SendRetireConnID informs the server that a previously used Connection ID has finished draining and can be retired.
func (s *Session) SendRetireConnID(oldCID [wire.CIDLen]byte) {
	if s.closed.Load() {
		return
	}
	var buf [1 + wire.CIDLen]byte
	fr := wire.AppendRetireConnID(buf[:0], oldCID)
	s.transmitInnerBlock(fr, false, false)
}

// ActiveStreamCount returns the current number of open multiplexed TCP streams.
func (s *Session) ActiveStreamCount() int {
	s.streamsMu.RLock()
	defer s.streamsMu.RUnlock()
	return len(s.streams)
}

// SendPing emits an immediate 1-RTT PING frame (used during QUIC port+DCID hopping to update server return path).
func (s *Session) SendPing() {
	if s.closed.Load() {
		return
	}
	s.suiteMu.RLock()
	ready := s.tx1RTT != nil
	s.suiteMu.RUnlock()
	if !ready {
		return
	}
	var ping [9]byte
	p := wire.AppendPing(ping[:0], uint64(time.Now().UnixMicro()), false)
	s.transmitInnerBlock(p, false, false)
}

// PromoteTo1RTT installs forward-secret `X25519MLKEM768` 1-RTT keys, emits HTTP/3 mimic frames,
// and flushes any frames queued under Strict 1-RTT Pure Post-Quantum mode.
func (s *Session) PromoteTo1RTT(tx, rx *qcrypto.TrafficCipherSuite, sendH3Mimic bool) {
	s.suiteMu.Lock()
	s.tx1RTT = tx
	s.rx1RTT = rx
	queued := s.pending1RTT
	s.pending1RTT = nil
	s.suiteMu.Unlock()

	now := time.Now()
	s.streamsMu.RLock()
	for _, st := range s.streams {
		st.resetSentTimestamps(now)
	}
	s.streamsMu.RUnlock()

	s.hsReadyOnce.Do(func() { close(s.hsReadyCh) })
	if sendH3Mimic {
		for _, mimic := range wire.BuildH3PostHandshakeMimicFrames() {
			s.transmitInnerBlock(mimic, false, false)
		}
	}
	for _, item := range queued {
		s.transmitInnerBlock(item.frames, false, item.useFEC)
	}
}

// OpenStream opens a new client-initiated reliable TCP proxy stream.
func (s *Session) OpenStream(host string, port uint16, initialData []byte) (*ReliableStream, error) {
	if s.closed.Load() {
		return nil, ErrStreamClosed
	}
	sid := s.nextStreamID.Add(2) - 2
	st := newReliableStream(s, sid, s.cfg.ShapingSched)
	s.streamsMu.Lock()
	s.streams[sid] = st
	s.streamsMu.Unlock()

	if overflow := st.enqueueConnect(host, port, initialData); len(overflow) > 0 {
		if _, err := st.Write(overflow); err != nil {
			_ = st.Close()
			return nil, err
		}
	}
	return st, nil
}

func (s *Session) removeStream(sid uint64) {
	s.streamsMu.Lock()
	delete(s.streams, sid)
	s.streamsMu.Unlock()
}

// SendUDPDatagram sends an unreliable UDP datagram (RFC 9298) with automatic MTU slicing.
func (s *Session) SendUDPDatagram(flowID uint64, host string, port uint16, payload []byte) {
	if s.closed.Load() {
		return
	}
	if len(payload) <= MaxUDPSlice {
		buf := make([]byte, 0, 32+len(payload))
		buf = wire.AppendUDPDatagram(buf, flowID, 0, 0, 1, host, port, payload)
		s.transmitInnerBlock(buf, true, true)
		return
	}
	fragID := uint16(s.fragSeq.Add(1))
	total := (len(payload) + MaxUDPSlice - 1) / MaxUDPSlice
	if total > 64 {
		return
	}
	for idx := 0; idx < total; idx++ {
		off := idx * MaxUDPSlice
		end := off + MaxUDPSlice
		if end > len(payload) {
			end = len(payload)
		}
		buf := make([]byte, 0, 32+(end-off))
		buf = wire.AppendUDPDatagram(buf, flowID, fragID, uint8(idx), uint8(total), host, port, payload[off:end])
		s.transmitInnerBlock(buf, true, true)
	}
}

func (s *Session) shouldUseFEC() bool {
	switch s.cfg.FECMode {
	case "always":
		return true
	case "off":
		return false
	default:
		return s.cc.ObservedLossRate() >= 0.015
	}
}

func (s *Session) transmitInnerBlock(innerFrames []byte, allow0RTT bool, useFEC bool) {
	if s.closed.Load() {
		return
	}
	s.suiteMu.RLock()
	suite := s.tx1RTT
	zeroSuite := s.c2s0RTT
	s.suiteMu.RUnlock()

	is0RTT := false
	if suite == nil {
		if allow0RTT && zeroSuite != nil {
			suite = zeroSuite
			is0RTT = true
		} else if allow0RTT {
			// Strict 1-RTT Pure Post-Quantum mode: queue early payload until 1-RTT ML-KEM-768 keys are installed!
			s.suiteMu.Lock()
			if s.tx1RTT != nil {
				suite = s.tx1RTT
				s.suiteMu.Unlock()
			} else {
				if len(s.pending1RTT) < maxPending1RTTBlks {
					s.pending1RTT = append(s.pending1RTT, pending1RTTItem{
						frames: append([]byte(nil), innerFrames...),
						useFEC: useFEC,
					})
				}
				s.suiteMu.Unlock()
				return
			}
		} else {
			return
		}
	}

	if useFEC && !is0RTT && s.shouldUseFEC() {
		gid, idx, gk, parity := s.fecEnc.Push(innerFrames)
		env := make([]byte, 0, 7+len(innerFrames))
		env = append(env, EnvFECMember)
		env = EncodeFECMember(env, gid, idx, gk, innerFrames)
		s.sealAndEmit(env, suite, false)

		if parity != nil {
			pFrame := make([]byte, 0, 12+len(parity.XORPayload))
			pFrame = append(pFrame, EnvPlain)
			pFrame = wire.AppendFECParity(pFrame, parity.GroupID, parity.GroupK, parity.XORPayload)
			s.sealAndEmit(pFrame, suite, false)
		} else {
			s.armFECTailTimer()
		}
		return
	}

	env := make([]byte, 1+len(innerFrames))
	env[0] = EnvPlain
	copy(env[1:], innerFrames)
	s.sealAndEmit(env, suite, is0RTT)
}

func (s *Session) armFECTailTimer() {
	s.fecMu.Lock()
	defer s.fecMu.Unlock()
	if s.fecTimer == nil {
		s.fecTimer = time.AfterFunc(12*time.Millisecond, s.flushFECTail)
	} else {
		s.fecTimer.Reset(12 * time.Millisecond)
	}
}

func (s *Session) flushFECTail() {
	if s.closed.Load() {
		return
	}
	s.suiteMu.RLock()
	suite := s.tx1RTT
	s.suiteMu.RUnlock()
	if suite == nil {
		return
	}
	parity := s.fecEnc.FlushPartial()
	if parity == nil {
		return
	}
	pFrame := make([]byte, 0, 12+len(parity.XORPayload))
	pFrame = append(pFrame, EnvPlain)
	pFrame = wire.AppendFECParity(pFrame, parity.GroupID, parity.GroupK, parity.XORPayload)
	s.sealAndEmit(pFrame, suite, false)
}

func (s *Session) sealAndEmit(envelope []byte, suite *qcrypto.TrafficCipherSuite, is0RTT bool) {
	pn := s.txPktNum.Add(1) - 1
	dcid := s.CurrentPeerDCID()
	pktBufPtr := bufpool.GetPacket()
	wirePkt, err := wire.PackShortHeader1RTT((*pktBufPtr)[:0], dcid, pn, envelope, suite, is0RTT)
	if err != nil {
		bufpool.PutPacket(pktBufPtr)
		return
	}
	pktLen := len(wirePkt)
	if s.cfg.OnTrafficBytes != nil {
		s.cfg.OnTrafficBytes(uint64(pktLen), 0)
	}

	delay := s.cc.ReserveSendDelay(pktLen)
	if delay <= 0 {
		s.cfg.SendUDP(wirePkt)
		bufpool.PutPacket(pktBufPtr)
		return
	}
	outCopy := append([]byte(nil), wirePkt...)
	bufpool.PutPacket(pktBufPtr)
	time.AfterFunc(delay, func() {
		if !s.closed.Load() {
			s.cfg.SendUDP(outCopy)
		}
	})
}

// FeedShortPacket authenticates and processes an inbound Short-Header 1-RTT or 0-RTT datagram.
func (s *Session) FeedShortPacket(datagram []byte) bool {
	s.suiteMu.RLock()
	rx1 := s.rx1RTT
	rx0 := s.c2s0RTT
	s.suiteMu.RUnlock()

	plainBufPtr := bufpool.GetPacket()
	defer bufpool.PutPacket(plainBufPtr)

	var body []byte
	var ok bool
	if rx1 != nil {
		_, _, _, body, ok = wire.UnpackShortHeader1RTT(*plainBufPtr, datagram, rx1)
	}
	if !ok && !s.cfg.IsClient && rx0 != nil {
		_, _, _, body, ok = wire.UnpackShortHeader1RTT(*plainBufPtr, datagram, rx0)
	}
	if !ok {
		return false
	}

	s.lastActiveNano.Store(time.Now().UnixNano())
	if s.cfg.OnTrafficBytes != nil {
		s.cfg.OnTrafficBytes(0, uint64(len(datagram)))
	}
	if len(body) == 0 {
		return true
	}

	switch body[0] {
	case EnvPlain:
		s.processInnerFrames(body[1:], false)
	case EnvFECMember:
		gid, idx, gk, inner, valid := DecodeFECMember(body[1:])
		if valid {
			s.processInnerFrames(inner, false)
			if recovered := s.fecDec.OnMember(gid, idx, gk, inner); recovered != nil {
				s.processInnerFrames(recovered, true)
			}
		}
	}
	return true
}

func (s *Session) processInnerFrames(raw []byte, fromFEC bool) {
	var stackFrames [8]wire.DecodedFrame
	frames, err := wire.DecodeFrames(raw, stackFrames[:0])
	if err != nil {
		return
	}
	for i := range frames {
		fr := &frames[i]
		switch fr.Type {
		case wire.FTFECParity:
			if !fromFEC {
				if rec := s.fecDec.OnParity(fr.FECGroupID, fr.FECGroupK, fr.Data); rec != nil {
					s.processInnerFrames(rec, true)
				}
			}

		case wire.FTNewConnID:
			if s.cfg.IsClient {
				s.spareMu.Lock()
				if _, dup := s.seenCIDSeq[fr.Seq]; !dup && len(s.sparePeerCIDs) < maxSparePeerCIDs {
					s.seenCIDSeq[fr.Seq] = struct{}{}
					s.sparePeerCIDs = append(s.sparePeerCIDs, fr.ConnID)
				}
				s.spareMu.Unlock()
			}

		case wire.FTRetireConnID:
			if !s.cfg.IsClient && s.cfg.OnRetireConnID != nil {
				s.cfg.OnRetireConnID(fr.ConnID)
			}

		case wire.FTPing:
			var pong [9]byte
			p := wire.AppendPing(pong[:0], fr.Timestamp, true)
			s.transmitInnerBlock(p, false, false)

		case wire.FTPong:
			nowUs := uint64(time.Now().UnixMicro())
			if nowUs >= fr.Timestamp {
				s.cc.OnRTTSample(float64(nowUs-fr.Timestamp) / 1000.0)
			}

		case wire.FTConnectTCP:
			s.streamsMu.Lock()
			st, exists := s.streams[fr.StreamID]
			if !exists {
				st = newReliableStream(s, fr.StreamID, s.cfg.ShapingSched)
				s.streams[fr.StreamID] = st
			}
			s.streamsMu.Unlock()

			if !exists {
				st.onRxConnectSeq0(fr.Data)
				if s.cfg.OnConnectTCP != nil {
					go s.cfg.OnConnectTCP(st, fr.Host, fr.Port)
				}
			} else {
				st.rxMu.Lock()
				cum, mask := st.ackStateLocked()
				st.rxMu.Unlock()
				st.emitAck(cum, mask)
			}

		case wire.FTStreamData:
			s.streamsMu.RLock()
			st := s.streams[fr.StreamID]
			s.streamsMu.RUnlock()
			if st != nil {
				st.onRxData(fr.Seq, fr.Flags, fr.Data)
			}

		case wire.FTStreamAck:
			s.streamsMu.RLock()
			st := s.streams[fr.StreamID]
			s.streamsMu.RUnlock()
			if st != nil {
				st.onRxAck(fr.Seq, fr.SackMask)
			}

		case wire.FTStreamRst:
			s.streamsMu.RLock()
			st := s.streams[fr.StreamID]
			s.streamsMu.RUnlock()
			if st != nil {
				st.closeInternal(fr.ErrCode, false)
			}

		case wire.FTUDPDatagram:
			s.handleUDPFrame(fr)

		case wire.FTConnClose:
			s.Close(false)
		}
	}
}

func (s *Session) handleUDPFrame(fr *wire.DecodedFrame) {
	if s.cfg.OnUDPDatagram == nil {
		return
	}
	if fr.FragTotal <= 1 {
		s.cfg.OnUDPDatagram(fr.FlowID, fr.Host, fr.Port, fr.Data)
		return
	}
	if fr.FragTotal > 64 || fr.FragIdx >= fr.FragTotal {
		return
	}

	key := udpFragKey{flowID: fr.FlowID, fragID: fr.FragID}
	s.fragMu.Lock()
	b, ok := s.udpFrag[key]
	if !ok {
		if len(s.udpFrag) >= 256 {
			cutoff := time.Now().Add(-5 * time.Second)
			for k, old := range s.udpFrag {
				if old.createdAt.Before(cutoff) {
					delete(s.udpFrag, k)
				}
			}
		}
		b = &udpFragBucket{createdAt: time.Now(), total: fr.FragTotal}
		s.udpFrag[key] = b
	}
	if b.parts[fr.FragIdx] == nil {
		b.parts[fr.FragIdx] = fr.Data
		b.got++
	}
	var assembled []byte
	if b.got == b.total {
		delete(s.udpFrag, key)
		totalLen := 0
		for i := uint8(0); i < b.total; i++ {
			totalLen += len(b.parts[i])
		}
		assembled = make([]byte, 0, totalLen)
		for i := uint8(0); i < b.total; i++ {
			assembled = append(assembled, b.parts[i]...)
		}
	}
	s.fragMu.Unlock()

	if assembled != nil {
		s.cfg.OnUDPDatagram(fr.FlowID, fr.Host, fr.Port, assembled)
	}
}

func (s *Session) maintenanceLoop() {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	lastPing := time.Now()
	var retxBatch [][]byte

	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			s.suiteMu.RLock()
			canTransmit := s.tx1RTT != nil || s.c2s0RTT != nil
			ready1RTT := s.tx1RTT != nil
			s.suiteMu.RUnlock()

			if canTransmit {
				baseRTO := s.cc.RTO()
				retxBatch = retxBatch[:0]

				s.streamsMu.RLock()
				for _, st := range s.streams {
					if !st.closed.Load() {
						retxBatch = st.collectExpiredRTO(now, baseRTO, retxBatch)
					}
				}
				s.streamsMu.RUnlock()

				for _, frame := range retxBatch {
					s.transmitInnerBlock(frame, true, true)
				}
			}

			if ready1RTT && now.Sub(lastPing) >= 12*time.Second {
				lastPing = now
				var ping [9]byte
				p := wire.AppendPing(ping[:0], uint64(now.UnixMicro()), false)
				s.transmitInnerBlock(p, false, false)
			}
		}
	}
}

// Close shuts down the session and releases all multiplexed streams.
func (s *Session) Close(sendFrame bool) {
	s.closeOnce.Do(func() {
		if sendFrame {
			s.suiteMu.RLock()
			has1RTT := s.tx1RTT != nil
			s.suiteMu.RUnlock()
			if has1RTT {
				cf := wire.AppendConnClose(nil, 0, "normal")
				s.transmitInnerBlock(cf, false, false)
			}
		}
		s.closed.Store(true)
		close(s.stopCh)

		s.fecMu.Lock()
		if s.fecTimer != nil {
			s.fecTimer.Stop()
		}
		s.fecMu.Unlock()

		s.streamsMu.Lock()
		list := make([]*ReliableStream, 0, len(s.streams))
		for _, st := range s.streams {
			list = append(list, st)
		}
		clear(s.streams)
		s.streamsMu.Unlock()

		for _, st := range list {
			st.closeInternal(0, false)
		}
	})
}

var _ io.ReadWriteCloser = (*ReliableStream)(nil)
