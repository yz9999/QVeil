package wire

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"

	"qveil/internal/config"
	qcrypto "qveil/internal/crypto"
)

func extractExtensionOrder(hs []byte) []uint16 {
	if len(hs) < 42 {
		return nil
	}
	pos := 4 + 2 + 32
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	compLen := int(hs[pos])
	pos += 1 + compLen
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	end := pos + extTotal

	var order []uint16
	for pos+4 <= end {
		et := binary.BigEndian.Uint16(hs[pos : pos+2])
		el := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		order = append(order, et)
		pos += 4 + el
	}
	return order
}

func TestQUICInitialDPIComplianceAndShortHeaderHP(t *testing.T) {
	_, pk, sid, err := qcrypto.GenerateServerCredentials()
	if err != nil {
		t.Fatal(err)
	}
	cliHS, err := qcrypto.InitiateClientHandshake(pk, sid, 0)
	if err != nil {
		t.Fatal(err)
	}

	var dcid, scid [CIDLen]byte
	_, _ = rand.Read(dcid[:])
	_, _ = rand.Read(scid[:])

	ch := BuildTLS13ClientHello("www.cloudflare.com", cliHS.ClientRandom, cliHS.SessionIDToken, cliHS.KeyShare0x11EC[:], scid[:])
	p0, err := PackQUICInitialPacket(dcid[:], scid[:], 0, 0, ch[:950], dcid[:], "client in", 1200)
	if err != nil {
		t.Fatal(err)
	}
	p1, err := PackQUICInitialPacket(dcid[:], scid[:], 1, 950, ch[950:], dcid[:], "client in", 1200)
	if err != nil {
		t.Fatal(err)
	}
	if len(p0) < 1200 || len(p1) < 1200 {
		t.Fatalf("RFC 9000 §14.1 requires QUIC Initial UDP datagrams >= 1200B")
	}

	u0, ok0 := UnpackQUICInitialPacket(p0, nil, "client in")
	u1, ok1 := UnpackQUICInitialPacket(p1, nil, "client in")
	if !ok0 || !ok1 {
		t.Fatalf("failed to unpack RFC 9001 QUIC v1 Initial packets")
	}
	reassembled := append(append([]byte(nil), u0.CryptoData...), u1.CryptoData...)
	parsed, ok := ParseTLS13ClientHello(reassembled)
	if !ok || parsed.SNI != "www.cloudflare.com" || len(parsed.KeyShare0x11EC) != qcrypto.ClientKeyShareLen {
		t.Fatalf("unexpected parsed ClientHello: ok=%v sni=%q ks=%d", ok, parsed.SNI, len(parsed.KeyShare0x11EC))
	}

	// Verify Short-Header 1-RTT with RFC 9001 AES-ECB Header Protection
	pkt, err := PackShortHeader1RTT(nil, dcid, 42, []byte{0x00, 0x01, 0x02, 0x03, 0x04}, cliHS.ZeroRTTC2S, true)
	if err != nil {
		t.Fatal(err)
	}
	gotCID, gotPN, got0RTT, gotBody, ok := UnpackShortHeader1RTT(nil, pkt, cliHS.ZeroRTTC2S)
	if !ok || gotCID != dcid || gotPN != 42 || !got0RTT || !bytes.Equal(gotBody, []byte{0x00, 0x01, 0x02, 0x03, 0x04}) {
		t.Fatalf("short header roundtrip failed")
	}
}

func TestChromeJA4GREASEAndExtensionShuffling(t *testing.T) {
	_, pk, sid, err := qcrypto.GenerateServerCredentials()
	if err != nil {
		t.Fatal(err)
	}
	cliHS, err := qcrypto.InitiateClientHandshake(pk, sid, 0)
	if err != nil {
		t.Fatal(err)
	}
	var scid [CIDLen]byte
	_, _ = rand.Read(scid[:])

	firstOrder := extractExtensionOrder(BuildTLS13ClientHello("www.cloudflare.com", cliHS.ClientRandom, cliHS.SessionIDToken, cliHS.KeyShare0x11EC[:], scid[:]))
	sawShuffled := false

	for i := 0; i < 12; i++ {
		qch := BuildTLS13ClientHello("www.cloudflare.com", cliHS.ClientRandom, cliHS.SessionIDToken, cliHS.KeyShare0x11EC[:], scid[:])
		pq, ok := ParseTLS13ClientHello(qch)
		if !ok || pq.SNI != "www.cloudflare.com" || len(pq.KeyShare0x11EC) != qcrypto.ClientKeyShareLen {
			t.Fatalf("QUIC ClientHello parse failed on iteration %d", i)
		}
		ord := extractExtensionOrder(qch)
		if len(ord) < 15 {
			t.Fatalf("expected Chrome-grade >=15 extensions (with GREASE bookends), got %d", len(ord))
		}
		// Check leading GREASE (0x?a?a)
		if (ord[0]&0x0f0f) != 0x0a0a || (ord[len(ord)-1]&0x0f0f) != 0x0a0a {
			t.Fatalf("expected leading & trailing RFC 8701 GREASE extensions, got 0x%04x / 0x%04x", ord[0], ord[len(ord)-1])
		}
		// Strip random GREASE bookends to verify core extension permutation changes
		if len(ord) == len(firstOrder) {
			for k := 1; k < len(ord)-1; k++ {
				if ord[k] != firstOrder[k] {
					sawShuffled = true
					break
				}
			}
		}

		tch := BuildTLS13TCPClientHello("www.cloudflare.com", cliHS.ClientRandom, cliHS.SessionIDToken, cliHS.KeyShare0x11EC[:])
		pt, ok := ParseTLS13ClientHello(tch)
		if !ok || pt.SNI != "www.cloudflare.com" || len(pt.KeyShare0x11EC) != qcrypto.ClientKeyShareLen {
			t.Fatalf("TCP TLS ClientHello parse failed on iteration %d", i)
		}
	}
	if !sawShuffled {
		t.Fatalf("expected Chromium Fisher-Yates extension shuffling across handshakes")
	}
}

func TestQUICHandshakeMimicConnIDFramesAndTCPCapture(t *testing.T) {
	_, pk, sid, _ := qcrypto.GenerateServerCredentials()
	cliHS, _ := qcrypto.InitiateClientHandshake(pk, sid, 0)

	var dcid, scid, newCID [CIDLen]byte
	_, _ = rand.Read(dcid[:])
	_, _ = rand.Read(scid[:])
	_, _ = rand.Read(newCID[:])

	hsPkt, err := PackQUICHandshakeMimicPacket(dcid[:], scid[:], 0, 1200, cliHS.ZeroRTTC2S)
	if err != nil || !IsQUICHandshakePacket(hsPkt) {
		t.Fatalf("expected valid QUIC v1 Long-Header Handshake mimic packet, err=%v", err)
	}

	var buf []byte
	buf = AppendNewConnID(buf, 7, newCID)
	buf = AppendRetireConnID(buf, dcid)
	frames, err := DecodeFrames(buf, nil)
	if err != nil || len(frames) != 2 {
		t.Fatalf("DecodeFrames failed for ConnID frames: err=%v len=%d", err, len(frames))
	}
	if frames[0].Type != FTNewConnID || frames[0].Seq != 7 || frames[0].ConnID != newCID {
		t.Fatalf("FTNewConnID mismatch: %+v", frames[0])
	}
	if frames[1].Type != FTRetireConnID || frames[1].ConnID != dcid {
		t.Fatalf("FTRetireConnID mismatch: %+v", frames[1])
	}

	// Verify byte-exact capture on non-TLS HTTP probe
	httpProbe := []byte("GET / HTTP/1.1\r\nHost: www.cloudflare.com\r\n\r\n")
	hsBody, captured, ok := ReadInitialTLSClientHelloWithCapture(bytes.NewReader(httpProbe))
	if ok || hsBody != nil || !bytes.Equal(captured[:5], httpProbe[:5]) {
		t.Fatalf("expected non-TLS HTTP probe rejection with exact prefix capture")
	}

	// Verify valid TLS ClientHello record capture
	tch := BuildTLS13TCPClientHello("www.cloudflare.com", cliHS.ClientRandom, cliHS.SessionIDToken, cliHS.KeyShare0x11EC[:])
	rec := WrapTLSRecord(TLSRecordHandshake, 0x01, tch)
	hsBody, captured, ok = ReadInitialTLSClientHelloWithCapture(bytes.NewReader(rec))
	if !ok || !bytes.Equal(hsBody, tch) || !bytes.Equal(captured, rec) {
		t.Fatalf("expected valid TLS record capture")
	}
}

func TestTLSInTLSShaperAndVisionDirectTransition(t *testing.T) {
	sched := ParseShapingSchedule(config.DefaultShapingScheme)
	shaper := NewStreamShaper(sched)

	innerCH := make([]byte, 5+512)
	copy(innerCH[:6], []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01})
	obs := InspectInnerTLS(innerCH)
	if !obs.IsTLSRecord || !obs.HasHandshake {
		t.Fatalf("expected inner TLS ClientHello detection")
	}

	segs := shaper.SplitWrite(innerCH)
	var joined []byte
	for _, s := range segs {
		joined = append(joined, s.Payload...)
	}
	if !bytes.Equal(joined, innerCH) {
		t.Fatalf("shaped split lost or corrupted inner TLS bytes")
	}

	// Feed steady inner TLS ApplicationData (0x17 0x03 0x03) past `stop=8`
	appRec := make([]byte, 5+1024)
	copy(appRec[:5], []byte{0x17, 0x03, 0x03, 0x04, 0x00})
	for i := 0; i < 9; i++ {
		_ = shaper.SplitWrite(appRec)
	}
	if !shaper.DirectMode() {
		t.Fatalf("expected Vision direct zero-overhead mode after steady ApplicationData")
	}
}
