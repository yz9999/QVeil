package crypto

import (
	"bytes"
	"crypto/ecdh"
	"testing"
	"time"
)

func TestHybridPQHandshakeAndReplayDefense(t *testing.T) {
	skRaw, pkRaw, sid, err := GenerateServerCredentials()
	if err != nil {
		t.Fatalf("GenerateServerCredentials: %v", err)
	}
	srvSK, err := ecdh.X25519().NewPrivateKey(skRaw[:])
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}

	nowMs := time.Now().UnixMilli()
	cli, err := InitiateClientHandshake(pkRaw, sid, nowMs)
	if err != nil {
		t.Fatalf("InitiateClientHandshake: %v", err)
	}
	if len(cli.KeyShare0x11EC) != ClientKeyShareLen {
		t.Fatalf("unexpected client key_share len: %d", len(cli.KeyShare0x11EC))
	}

	allowed := map[[8]byte]string{sid: "alice"}
	rf := NewReplayFilter(AuthClockSkewMs)

	acc, ok := ServerVerifyAndAccept(
		srvSK,
		allowed,
		rf,
		cli.ClientRandom[:],
		cli.SessionIDToken[:],
		cli.KeyShare0x11EC[:],
		nowMs,
	)
	if !ok || acc == nil || acc.UserName != "alice" {
		t.Fatalf("expected valid server accept")
	}

	// Replay of identical ClientHello MUST be rejected
	if _, replayOK := ServerVerifyAndAccept(
		srvSK,
		allowed,
		rf,
		cli.ClientRandom[:],
		cli.SessionIDToken[:],
		cli.KeyShare0x11EC[:],
		nowMs,
	); replayOK {
		t.Fatalf("expected replay attack to be rejected")
	}

	// Finalize 1-RTT X25519MLKEM768 keys and verify AEAD roundtrip
	c2s, s2c, err := cli.Finalize(acc.ServerRandom, acc.ServerKeyShare[:])
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}

	msg := []byte("post-quantum-h3-frame-payload")
	aad := []byte("hdr-aad")
	ct := c2s.SealPayload(nil, 7, aad, msg)
	pt, err := acc.C2S1RTT.OpenPayload(nil, 7, aad, ct)
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("c2s 1-RTT AEAD mismatch: %v", err)
	}

	ctBack := acc.S2C1RTT.SealPayload(nil, 9, aad, msg)
	ptBack, err := s2c.OpenPayload(nil, 9, aad, ctBack)
	if err != nil || !bytes.Equal(ptBack, msg) {
		t.Fatalf("s2c 1-RTT AEAD mismatch: %v", err)
	}
}
