package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"time"
)

const (
	// ClientKeyShareLen is 1184B (ML-KEM-768 ek) + 32B (X25519 pub) = 1216B per RFC 10024 (0x11EC).
	ClientKeyShareLen = mlkem.EncapsulationKeySize768 + 32
	// ServerKeyShareLen is 1088B (ML-KEM-768 ct) + 32B (X25519 pub) = 1120B per RFC 10024 (0x11EC).
	ServerKeyShareLen = mlkem.CiphertextSize768 + 32
)

// TrafficCipherSuite holds directional hardware-accelerated AES-256-GCM and RFC 9001 §5.4.3 AES-ECB HP keys.
type TrafficCipherSuite struct {
	aead    cipher.AEAD
	hpBlock cipher.Block
	iv      [12]byte
}

// DeriveDirectionalSuite derives directional AEAD + Header Protection keys via Go 1.24 crypto/hkdf.
func DeriveDirectionalSuite(secret []byte, labelPrefix string) (*TrafficCipherSuite, error) {
	aeadKey, err := hkdf.Key(sha256.New, secret, []byte("qveil-v1-salt"), labelPrefix+"/key", 32)
	if err != nil {
		return nil, err
	}
	ivSlice, err := hkdf.Key(sha256.New, secret, []byte("qveil-v1-salt"), labelPrefix+"/iv", 12)
	if err != nil {
		return nil, err
	}
	hpKey, err := hkdf.Key(sha256.New, secret, []byte("qveil-v1-salt"), labelPrefix+"/hp", 16)
	if err != nil {
		return nil, err
	}
	aesBlock, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(aesBlock)
	if err != nil {
		return nil, err
	}
	hpBlk, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	suite := &TrafficCipherSuite{
		aead:    gcm,
		hpBlock: hpBlk,
	}
	copy(suite.iv[:], ivSlice)
	return suite, nil
}

func (s *TrafficCipherSuite) makeNonce(pktNum uint64) [12]byte {
	n := s.iv
	var pnBuf [8]byte
	binary.BigEndian.PutUint64(pnBuf[:], pktNum)
	for i := 0; i < 8; i++ {
		n[4+i] ^= pnBuf[i]
	}
	return n
}

// SealPayload appends encrypted ciphertext + 16-byte GCM tag onto `dst`.
func (s *TrafficCipherSuite) SealPayload(dst []byte, pktNum uint64, aad, plaintext []byte) []byte {
	nonce := s.makeNonce(pktNum)
	return s.aead.Seal(dst, nonce[:], plaintext, aad)
}

// OpenPayload decrypts and authenticates `ciphertext` into `dst`.
func (s *TrafficCipherSuite) OpenPayload(dst []byte, pktNum uint64, aad, ciphertext []byte) ([]byte, error) {
	nonce := s.makeNonce(pktNum)
	return s.aead.Open(dst, nonce[:], ciphertext, aad)
}

// HeaderMask computes the 5-byte RFC 9001 Section 5.4.3 AES-ECB Header Protection mask from a 16-byte sample.
func (s *TrafficCipherSuite) HeaderMask(sample16 []byte) ([5]byte, error) {
	var mask [5]byte
	if len(sample16) < 16 {
		return mask, errors.New("header protection sample shorter than 16 bytes")
	}
	var out [16]byte
	s.hpBlock.Encrypt(out[:], sample16[:16])
	copy(mask[:], out[:5])
	return mask, nil
}

// GenerateServerCredentials creates a certless static X25519 keypair + 8-byte short_id.
func GenerateServerCredentials() (privKey [32]byte, pubKey [32]byte, shortID [8]byte, err error) {
	sk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return privKey, pubKey, shortID, err
	}
	copy(privKey[:], sk.Bytes())
	copy(pubKey[:], sk.PublicKey().Bytes())
	if _, err := rand.Read(shortID[:]); err != nil {
		return privKey, pubKey, shortID, err
	}
	return privKey, pubKey, shortID, nil
}

// PublicKeyFromPrivate derives the 32-byte X25519 public key corresponding to a 32-byte private key.
func PublicKeyFromPrivate(privRaw []byte) ([32]byte, error) {
	var pub [32]byte
	sk, err := ecdh.X25519().NewPrivateKey(privRaw)
	if err != nil {
		return pub, err
	}
	copy(pub[:], sk.PublicKey().Bytes())
	return pub, nil
}

// ClientHandshakeState maintains ephemeral ML-KEM-768 + X25519 state during Flight 1 -> Flight 2.
type ClientHandshakeState struct {
	ClientRandom    [32]byte
	SessionIDToken  [32]byte
	KeyShare0x11EC  [ClientKeyShareLen]byte
	mlkemDK         *mlkem.DecapsulationKey768
	x25519EphSK     *ecdh.PrivateKey
	ssAuth          []byte
	ZeroRTTC2S      *TrafficCipherSuite
}

// InitiateClientHandshake builds the Certless Reality-H3 token + RFC 10024 `X25519MLKEM768` share.
func InitiateClientHandshake(serverPubKey [32]byte, shortID [8]byte, nowMs int64) (*ClientHandshakeState, error) {
	if nowMs == 0 {
		nowMs = time.Now().UnixMilli()
	}
	dkPQ, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	ekBytes := dkPQ.EncapsulationKey().Bytes()

	skEph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pkEphBytes := skEph.PublicKey().Bytes()

	srvPK, err := ecdh.X25519().NewPublicKey(serverPubKey[:])
	if err != nil {
		return nil, err
	}
	ssAuth, err := skEph.ECDH(srvPK)
	if err != nil {
		return nil, err
	}

	st := &ClientHandshakeState{
		mlkemDK:     dkPQ,
		x25519EphSK: skEph,
		ssAuth:      ssAuth,
	}
	if _, err := rand.Read(st.ClientRandom[:]); err != nil {
		return nil, err
	}
	copy(st.KeyShare0x11EC[:mlkem.EncapsulationKeySize768], ekBytes)
	copy(st.KeyShare0x11EC[mlkem.EncapsulationKeySize768:], pkEphBytes)

	// Seal [unix_ms(8B) || short_id(8B)] -> 16B ciphertext + 16B GCM tag = 32B TLS session_id!
	authKey, err := hkdf.Key(sha256.New, ssAuth, st.ClientRandom[:], "qveil/reality-h3/auth-v1", 32)
	if err != nil {
		return nil, err
	}
	ivHash := sha256.New()
	ivHash.Write([]byte("qveil/auth-iv/"))
	ivHash.Write(st.ClientRandom[:])
	ivHash.Write(pkEphBytes)
	authNonce := ivHash.Sum(nil)[:12]

	aadHash := sha256.Sum256(st.KeyShare0x11EC[:])
	var plain [16]byte
	binary.BigEndian.PutUint64(plain[:8], uint64(nowMs))
	copy(plain[8:], shortID[:])

	blk, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, authNonce, plain[:], aadHash[:])
	copy(st.SessionIDToken[:], sealed)

	// Derive 0-RTT early data key bound to ss_auth || SHA3-256(ek_PQ)
	ekDigest := sha3.Sum256(ekBytes)
	earlyIKM := make([]byte, 0, len(ssAuth)+32)
	earlyIKM = append(earlyIKM, ssAuth...)
	earlyIKM = append(earlyIKM, ekDigest[:]...)
	earlySecret, err := hkdf.Key(sha256.New, earlyIKM, st.ClientRandom[:], "qveil/0rtt-master", 32)
	if err != nil {
		return nil, err
	}
	st.ZeroRTTC2S, err = DeriveDirectionalSuite(earlySecret, "c2s-0rtt")
	if err != nil {
		return nil, err
	}
	return st, nil
}

// Finalize processes the ServerHello 1120B `0x11EC` share and returns `(c2s1RTT, s2c1RTT)`.
func (st *ClientHandshakeState) Finalize(serverRandom [32]byte, serverKeyShare []byte) (*TrafficCipherSuite, *TrafficCipherSuite, error) {
	if len(serverKeyShare) != ServerKeyShareLen {
		return nil, nil, errors.New("invalid RFC 10024 server key_share length")
	}
	ctPQ := serverKeyShare[:mlkem.CiphertextSize768]
	srvEphPKBytes := serverKeyShare[mlkem.CiphertextSize768:]

	ssPQ, err := st.mlkemDK.Decapsulate(ctPQ)
	if err != nil {
		return nil, nil, err
	}
	srvEphPK, err := ecdh.X25519().NewPublicKey(srvEphPKBytes)
	if err != nil {
		return nil, nil, err
	}
	ssECDHE, err := st.x25519EphSK.ECDH(srvEphPK)
	if err != nil {
		return nil, nil, err
	}

	th := sha256.New()
	th.Write(st.ClientRandom[:])
	th.Write(st.SessionIDToken[:])
	th.Write(st.KeyShare0x11EC[:])
	th.Write(serverRandom[:])
	th.Write(serverKeyShare)
	transcript := th.Sum(nil)

	ikm := make([]byte, 0, len(ssPQ)+len(ssECDHE)+len(st.ssAuth))
	ikm = append(ikm, ssPQ...)
	ikm = append(ikm, ssECDHE...)
	ikm = append(ikm, st.ssAuth...)

	master1RTT, err := hkdf.Key(sha256.New, ikm, transcript, "qveil/1rtt-pq-hybrid-master", 32)
	if err != nil {
		return nil, nil, err
	}
	c2s, err := DeriveDirectionalSuite(master1RTT, "c2s-1rtt")
	if err != nil {
		return nil, nil, err
	}
	s2c, err := DeriveDirectionalSuite(master1RTT, "s2c-1rtt")
	if err != nil {
		return nil, nil, err
	}
	return c2s, s2c, nil
}

// ServerAcceptResult contains negotiated cryptographic state for an authenticated QVeil session.
type ServerAcceptResult struct {
	MatchedShortID [8]byte
	UserName       string
	ServerRandom   [32]byte
	ServerKeyShare [ServerKeyShareLen]byte
	ZeroRTTC2S     *TrafficCipherSuite
	C2S1RTT        *TrafficCipherSuite
	S2C1RTT        *TrafficCipherSuite
}

// ServerVerifyAndAccept authenticates a ClientHello in constant-time AEAD; returns `(nil, false)` on any probe/mismatch.
func ServerVerifyAndAccept(
	serverPrivKey *ecdh.PrivateKey,
	allowedUsers map[[8]byte]string,
	replay *ReplayFilter,
	clientRandom []byte,
	sessionIDToken []byte,
	clientKeyShare []byte,
	nowMs int64,
) (*ServerAcceptResult, bool) {
	if len(clientRandom) != 32 || len(sessionIDToken) != 32 || len(clientKeyShare) != ClientKeyShareLen {
		return nil, false
	}
	ekBytes := clientKeyShare[:mlkem.EncapsulationKeySize768]
	cliEphPKBytes := clientKeyShare[mlkem.EncapsulationKeySize768:]

	cliEphPK, err := ecdh.X25519().NewPublicKey(cliEphPKBytes)
	if err != nil {
		return nil, false
	}
	ssAuth, err := serverPrivKey.ECDH(cliEphPK)
	if err != nil {
		return nil, false
	}

	authKey, err := hkdf.Key(sha256.New, ssAuth, clientRandom, "qveil/reality-h3/auth-v1", 32)
	if err != nil {
		return nil, false
	}
	ivHash := sha256.New()
	ivHash.Write([]byte("qveil/auth-iv/"))
	ivHash.Write(clientRandom)
	ivHash.Write(cliEphPKBytes)
	authNonce := ivHash.Sum(nil)[:12]

	aadHash := sha256.Sum256(clientKeyShare)
	blk, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, false
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, false
	}
	var plainBuf [16]byte
	plain, err := gcm.Open(plainBuf[:0], authNonce, sessionIDToken, aadHash[:])
	if err != nil || len(plain) != 16 {
		return nil, false
	}

	tsMs := int64(binary.BigEndian.Uint64(plain[:8]))
	var sid [8]byte
	copy(sid[:], plain[8:16])

	userName, ok := allowedUsers[sid]
	if !ok {
		return nil, false
	}
	var tokArr [32]byte
	copy(tokArr[:], sessionIDToken)
	if !replay.CheckAndRecord(tokArr, tsMs, nowMs) {
		return nil, false
	}

	// FIPS 203 Section 7.2 encapsulation key modulus check + Encapsulate
	ekPQ, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, false
	}
	ssPQ, ctPQ := ekPQ.Encapsulate()

	srvEphSK, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, false
	}
	ssECDHE, err := srvEphSK.ECDH(cliEphPK)
	if err != nil {
		return nil, false
	}

	res := &ServerAcceptResult{
		MatchedShortID: sid,
		UserName:       userName,
	}
	if _, err := rand.Read(res.ServerRandom[:]); err != nil {
		return nil, false
	}
	copy(res.ServerKeyShare[:mlkem.CiphertextSize768], ctPQ)
	copy(res.ServerKeyShare[mlkem.CiphertextSize768:], srvEphSK.PublicKey().Bytes())

	ekDigest := sha3.Sum256(ekBytes)
	earlyIKM := make([]byte, 0, len(ssAuth)+32)
	earlyIKM = append(earlyIKM, ssAuth...)
	earlyIKM = append(earlyIKM, ekDigest[:]...)
	earlySecret, err := hkdf.Key(sha256.New, earlyIKM, clientRandom, "qveil/0rtt-master", 32)
	if err != nil {
		return nil, false
	}
	res.ZeroRTTC2S, err = DeriveDirectionalSuite(earlySecret, "c2s-0rtt")
	if err != nil {
		return nil, false
	}

	th := sha256.New()
	th.Write(clientRandom)
	th.Write(sessionIDToken)
	th.Write(clientKeyShare)
	th.Write(res.ServerRandom[:])
	th.Write(res.ServerKeyShare[:])
	transcript := th.Sum(nil)

	ikm := make([]byte, 0, len(ssPQ)+len(ssECDHE)+len(ssAuth))
	ikm = append(ikm, ssPQ...)
	ikm = append(ikm, ssECDHE...)
	ikm = append(ikm, ssAuth...)

	master1RTT, err := hkdf.Key(sha256.New, ikm, transcript, "qveil/1rtt-pq-hybrid-master", 32)
	if err != nil {
		return nil, false
	}
	res.C2S1RTT, err = DeriveDirectionalSuite(master1RTT, "c2s-1rtt")
	if err != nil {
		return nil, false
	}
	res.S2C1RTT, err = DeriveDirectionalSuite(master1RTT, "s2c-1rtt")
	if err != nil {
		return nil, false
	}
	return res, true
}
