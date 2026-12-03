package wire

import (
	"bytes"
	"crypto/rand"
	"testing"

	"qveil/internal/config"
	qcrypto "qveil/internal/crypto"
)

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
