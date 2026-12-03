package wire

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	qcrypto "qveil/internal/crypto"
)

const (
	QUICv1Version          uint32 = 0x00000001
	TLSGroupX25519MLKEM768 uint16 = 0x11EC
	TLSGroupX25519         uint16 = 0x001D
	CIDLen                        = 8
)

// RFC 9001 Section 5.2 standard QUIC v1 Initial salt: 0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a.
var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
	0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
	0xcc, 0xbb, 0x7f, 0x0a,
}

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 3+len(fullLabel)+1+len(context))
	info = append(info, byte(length>>8), byte(length), byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

func quicInitialKeys(dcid []byte, roleLabel string) (key, iv, hp []byte, err error) {
	initialSecret, err := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	if err != nil {
		return nil, nil, nil, err
	}
	sideSecret, err := hkdfExpandLabel(initialSecret, roleLabel, nil, 32)
	if err != nil {
		return nil, nil, nil, err
	}
	key, err = hkdfExpandLabel(sideSecret, "quic key", nil, 16)
	if err != nil {
		return nil, nil, nil, err
	}
	iv, err = hkdfExpandLabel(sideSecret, "quic iv", nil, 12)
	if err != nil {
		return nil, nil, nil, err
	}
	hp, err = hkdfExpandLabel(sideSecret, "quic hp", nil, 16)
	if err != nil {
		return nil, nil, nil, err
	}
	return key, iv, hp, nil
}

// BuildTLS13ClientHello constructs an authentic TLS 1.3 ClientHello with ALPN `h3` & `0x11EC` key_share.
func BuildTLS13ClientHello(sni string, clientRandom [32]byte, sessionID [32]byte, keyShare []byte, scid []byte) []byte {
	sniBytes := []byte(sni)

	// Ext 0x0000: server_name
	extSNI := make([]byte, 0, 9+len(sniBytes))
	extSNI = binary.BigEndian.AppendUint16(extSNI, 0x0000)
	extSNI = binary.BigEndian.AppendUint16(extSNI, uint16(len(sniBytes)+5))
	extSNI = binary.BigEndian.AppendUint16(extSNI, uint16(len(sniBytes)+3))
	extSNI = append(extSNI, 0x00)
	extSNI = binary.BigEndian.AppendUint16(extSNI, uint16(len(sniBytes)))
	extSNI = append(extSNI, sniBytes...)

	// Ext 0x0010: ALPN ("h3")
	extALPN := []byte{0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '3'}

	// Ext 0x002b: supported_versions (TLS 1.3 = 0x0304)
	extVers := []byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04}

	// Ext 0x000a: supported_groups (0x11ec, 0x001d)
	extGroups := []byte{0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x11, 0xec, 0x00, 0x1d}

	// Ext 0x000d: signature_algorithms
	extSig := []byte{0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x08, 0x07}

	// Ext 0x002d: psk_key_exchange_modes (psk_dhe_ke = 1)
	extPSKMode := []byte{0x00, 0x2d, 0x00, 0x02, 0x01, 0x01}

	// Ext 0x0039: quic_transport_parameters (initial_max_data, initial_max_streams_bidi, max_datagram_frame_size, initial_scid)
	tp := make([]byte, 0, 32)
	tp = AppendVarint(tp, 0x04)
	tp = AppendVarint(tp, 4)
	tp = binary.BigEndian.AppendUint32(tp, 0x80000000|1048576)
	tp = AppendVarint(tp, 0x08)
	tp = AppendVarint(tp, 2)
	tp = binary.BigEndian.AppendUint16(tp, 0x4000|256)
	tp = AppendVarint(tp, 0x20)
	tp = AppendVarint(tp, 4)
	tp = binary.BigEndian.AppendUint32(tp, 0x80000000|65535)
	tp = AppendVarint(tp, 0x0f)
	tp = AppendVarint(tp, uint64(len(scid)))
	tp = append(tp, scid...)

	extTP := make([]byte, 0, 4+len(tp))
	extTP = binary.BigEndian.AppendUint16(extTP, 0x0039)
	extTP = binary.BigEndian.AppendUint16(extTP, uint16(len(tp)))
	extTP = append(extTP, tp...)

	// Ext 0x0033: key_share (0x11EC)
	extKS := make([]byte, 0, 10+len(keyShare))
	extKS = binary.BigEndian.AppendUint16(extKS, 0x0033)
	extKS = binary.BigEndian.AppendUint16(extKS, uint16(len(keyShare)+6))
	extKS = binary.BigEndian.AppendUint16(extKS, uint16(len(keyShare)+4))
	extKS = binary.BigEndian.AppendUint16(extKS, TLSGroupX25519MLKEM768)
	extKS = binary.BigEndian.AppendUint16(extKS, uint16(len(keyShare)))
	extKS = append(extKS, keyShare...)

	exts := make([]byte, 0, len(extSNI)+len(extALPN)+len(extVers)+len(extGroups)+len(extSig)+len(extPSKMode)+len(extTP)+len(extKS))
	exts = append(exts, extSNI...)
	exts = append(exts, extALPN...)
	exts = append(exts, extVers...)
	exts = append(exts, extGroups...)
	exts = append(exts, extSig...)
	exts = append(exts, extPSKMode...)
	exts = append(exts, extTP...)
	exts = append(exts, extKS...)

	body := make([]byte, 0, 2+32+1+32+8+2+2+len(exts))
	body = append(body, 0x03, 0x03)
	body = append(body, clientRandom[:]...)
	body = append(body, 32)
	body = append(body, sessionID[:]...)
	// CipherSuites: TLS_AES_128_GCM_SHA256 (0x1301), TLS_AES_256_GCM_SHA384 (0x1302), TLS_CHACHA20_POLY1305_SHA256 (0x1303)
	body = append(body, 0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03)
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	msg := make([]byte, 4+len(body))
	msg[0] = 0x01
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	return msg
}

// ParsedClientHello holds fields extracted from an incoming TLS 1.3 ClientHello.
type ParsedClientHello struct {
	ClientRandom   []byte
	SessionID      []byte
	SNI            string
	KeyShare0x11EC []byte
}

// ParseTLS13ClientHello parses a reassembled TLS 1.3 ClientHello from CRYPTO frames.
func ParseTLS13ClientHello(hs []byte) (*ParsedClientHello, bool) {
	if len(hs) < 42 || hs[0] != 0x01 {
		return nil, false
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+msgLen {
		return nil, false
	}
	pos := 4
	if binary.BigEndian.Uint16(hs[pos:pos+2]) != 0x0303 {
		return nil, false
	}
	pos += 2
	cliRand := hs[pos : pos+32]
	pos += 32
	sidLen := int(hs[pos])
	pos++
	if pos+sidLen+2 > 4+msgLen {
		return nil, false
	}
	sid := hs[pos : pos+sidLen]
	pos += sidLen

	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos >= 4+msgLen {
		return nil, false
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > 4+msgLen {
		return nil, false
	}
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	endExt := pos + extTotal
	if endExt > 4+msgLen {
		return nil, false
	}

	out := &ParsedClientHello{
		ClientRandom: cliRand,
		SessionID:    sid,
	}
	for pos+4 <= endExt {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > endExt {
			return nil, false
		}
		extData := hs[pos : pos+extLen]
		pos += extLen

		switch extType {
		case 0x0000:
			if len(extData) >= 5 {
				nLen := int(binary.BigEndian.Uint16(extData[3:5]))
				if 5+nLen <= len(extData) {
					out.SNI = string(extData[5 : 5+nLen])
				}
			}
		case 0x0033:
			if len(extData) >= 2 {
				listLen := int(binary.BigEndian.Uint16(extData[:2]))
				kpos := 2
				for kpos+4 <= 2+listLen && kpos+4 <= len(extData) {
					grp := binary.BigEndian.Uint16(extData[kpos : kpos+2])
					klen := int(binary.BigEndian.Uint16(extData[kpos+2 : kpos+4]))
					kpos += 4
					if kpos+klen > len(extData) {
						return nil, false
					}
					if grp == TLSGroupX25519MLKEM768 {
						out.KeyShare0x11EC = extData[kpos : kpos+klen]
					}
					kpos += klen
				}
			}
		}
	}
	return out, true
}

// BuildTLS13ServerHello encodes a valid TLS 1.3 ServerHello selecting TLS_AES_256_GCM_SHA384 (`0x1302`) + `0x11EC`.
func BuildTLS13ServerHello(serverRandom [32]byte, echoSessionID []byte, serverKeyShare []byte) []byte {
	extVers := []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
	extKS := make([]byte, 0, 8+len(serverKeyShare))
	extKS = binary.BigEndian.AppendUint16(extKS, 0x0033)
	extKS = binary.BigEndian.AppendUint16(extKS, uint16(len(serverKeyShare)+4))
	extKS = binary.BigEndian.AppendUint16(extKS, TLSGroupX25519MLKEM768)
	extKS = binary.BigEndian.AppendUint16(extKS, uint16(len(serverKeyShare)))
	extKS = append(extKS, serverKeyShare...)

	extsLen := len(extVers) + len(extKS)
	body := make([]byte, 0, 2+32+1+len(echoSessionID)+3+2+extsLen)
	body = append(body, 0x03, 0x03)
	body = append(body, serverRandom[:]...)
	body = append(body, byte(len(echoSessionID)))
	body = append(body, echoSessionID...)
	body = append(body, 0x13, 0x02, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(extsLen))
	body = append(body, extVers...)
	body = append(body, extKS...)

	msg := make([]byte, 4+len(body))
	msg[0] = 0x02
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	return msg
}

// ParseTLS13ServerHello extracts `(serverRandom, serverKeyShare0x11EC)` from a TLS 1.3 ServerHello.
func ParseTLS13ServerHello(hs []byte) ([32]byte, []byte, bool) {
	var srvRand [32]byte
	if len(hs) < 44 || hs[0] != 0x02 {
		return srvRand, nil, false
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+msgLen {
		return srvRand, nil, false
	}
	pos := 6
	copy(srvRand[:], hs[pos:pos+32])
	pos += 32
	sidLen := int(hs[pos])
	pos += 1 + sidLen + 3
	if pos+2 > 4+msgLen {
		return srvRand, nil, false
	}
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	endExt := pos + extTotal
	if endExt > 4+msgLen {
		return srvRand, nil, false
	}
	var ks []byte
	for pos+4 <= endExt {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > endExt {
			return srvRand, nil, false
		}
		extData := hs[pos : pos+extLen]
		pos += extLen
		if extType == 0x0033 && len(extData) >= 4 {
			grp := binary.BigEndian.Uint16(extData[:2])
			klen := int(binary.BigEndian.Uint16(extData[2:4]))
			if grp == TLSGroupX25519MLKEM768 && 4+klen <= len(extData) {
				ks = extData[4 : 4+klen]
			}
		}
	}
	if ks == nil {
		return srvRand, nil, false
	}
	return srvRand, ks, true
}

// PackQUICInitialPacket builds & protects an RFC 9000 / RFC 9001 QUIC v1 Initial UDP datagram.
func PackQUICInitialPacket(
	dcid, scid []byte,
	pktNum uint16,
	cryptoOffset uint64,
	cryptoChunk []byte,
	initialDCIDForKeys []byte,
	roleLabel string,
	minDatagramSize int,
) ([]byte, error) {
	key, iv, hp, err := quicInitialKeys(initialDCIDForKeys, roleLabel)
	if err != nil {
		return nil, err
	}
	payload := make([]byte, 0, 10+len(cryptoChunk))
	payload = append(payload, 0x06) // CRYPTO frame
	payload = AppendVarint(payload, cryptoOffset)
	payload = AppendVarint(payload, uint64(len(cryptoChunk)))
	payload = append(payload, cryptoChunk...)

	const firstByte byte = 0xC1 // Long Header | Fixed | Initial(00) | PN_Len=2B(01)
	var pnBytes [2]byte
	binary.BigEndian.PutUint16(pnBytes[:], pktNum)

	hdrPrefix := make([]byte, 0, 7+len(dcid)+len(scid))
	hdrPrefix = append(hdrPrefix, firstByte)
	hdrPrefix = binary.BigEndian.AppendUint32(hdrPrefix, QUICv1Version)
	hdrPrefix = append(hdrPrefix, byte(len(dcid)))
	hdrPrefix = append(hdrPrefix, dcid...)
	hdrPrefix = append(hdrPrefix, byte(len(scid)))
	hdrPrefix = append(hdrPrefix, scid...)
	hdrPrefix = append(hdrPrefix, 0x00) // Token length = 0

	provisional := len(hdrPrefix) + 2 + 2 + len(payload) + 16
	padLen := 0
	if minDatagramSize > provisional {
		padLen = minDatagramSize - provisional
	}
	if 2+len(payload)+padLen+16 < 20 {
		padLen = 20 - (2 + len(payload) + 16)
	}
	if padLen > 0 {
		payload = append(payload, make([]byte, padLen)...)
	}

	remLen := uint16(2 + len(payload) + 16)
	var lenVarint [2]byte
	binary.BigEndian.PutUint16(lenVarint[:], 0x4000|remLen)

	aad := make([]byte, 0, len(hdrPrefix)+4)
	aad = append(aad, hdrPrefix...)
	aad = append(aad, lenVarint[:]...)
	aad = append(aad, pnBytes[:]...)

	nonce := make([]byte, 12)
	copy(nonce, iv)
	nonce[10] ^= pnBytes[0]
	nonce[11] ^= pnBytes[1]

	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, payload, aad)

	hpBlk, err := aes.NewCipher(hp)
	if err != nil {
		return nil, err
	}
	var mask [16]byte
	hpBlk.Encrypt(mask[:], ciphertext[2:18]) // 4 bytes past pn_offset (PN is 2 bytes)

	out := make([]byte, 0, len(aad)+len(ciphertext))
	out = append(out, firstByte^(mask[0]&0x0F))
	out = append(out, hdrPrefix[1:]...)
	out = append(out, lenVarint[:]...)
	out = append(out, pnBytes[0]^mask[1], pnBytes[1]^mask[2])
	out = append(out, ciphertext...)
	return out, nil
}

// UnpackedInitialPacket represents a verified & decrypted QUIC v1 Initial packet.
type UnpackedInitialPacket struct {
	DCID         []byte
	SCID         []byte
	PktNum       uint32
	CryptoOffset uint64
	CryptoData   []byte
}

// UnpackQUICInitialPacket verifies header protection and AES-128-GCM tag on a QUIC v1 Initial packet.
func UnpackQUICInitialPacket(datagram []byte, initialDCIDForKeys []byte, expectedRoleLabel string) (*UnpackedInitialPacket, bool) {
	if len(datagram) < 32 || (datagram[0]&0xF0) != 0xC0 {
		return nil, false
	}
	if binary.BigEndian.Uint32(datagram[1:5]) != QUICv1Version {
		return nil, false
	}
	pos := 5
	dcidLen := int(datagram[pos])
	pos++
	if dcidLen > 20 || pos+dcidLen+1 > len(datagram) {
		return nil, false
	}
	dcid := datagram[pos : pos+dcidLen]
	pos += dcidLen
	scidLen := int(datagram[pos])
	pos++
	if scidLen > 20 || pos+scidLen+1 > len(datagram) {
		return nil, false
	}
	scid := datagram[pos : pos+scidLen]
	pos += scidLen

	tokLen, nextPos, err := DecodeVarint(datagram, pos)
	if err != nil || uint64(nextPos)+tokLen > uint64(len(datagram)) {
		return nil, false
	}
	pos = nextPos + int(tokLen)

	remLen, pnOffset, err := DecodeVarint(datagram, pos)
	if err != nil || uint64(pnOffset)+remLen > uint64(len(datagram)) || pnOffset+20 > len(datagram) {
		return nil, false
	}

	keyDCID := dcid
	if len(initialDCIDForKeys) > 0 {
		keyDCID = initialDCIDForKeys
	}
	key, iv, hp, err := quicInitialKeys(keyDCID, expectedRoleLabel)
	if err != nil {
		return nil, false
	}

	hpBlk, err := aes.NewCipher(hp)
	if err != nil {
		return nil, false
	}
	var mask [16]byte
	hpBlk.Encrypt(mask[:], datagram[pnOffset+4:pnOffset+20])

	unprotFirst := datagram[0] ^ (mask[0] & 0x0F)
	pnLen := int(unprotFirst&0x03) + 1
	if pnOffset+pnLen > len(datagram) || int(remLen) < pnLen+16 {
		return nil, false
	}
	var pnBytes [4]byte
	var pktNum uint32
	for i := 0; i < pnLen; i++ {
		b := datagram[pnOffset+i] ^ mask[1+i]
		pnBytes[i] = b
		pktNum = (pktNum << 8) | uint32(b)
	}

	aad := make([]byte, 0, pnOffset+pnLen)
	aad = append(aad, unprotFirst)
	aad = append(aad, datagram[1:pnOffset]...)
	aad = append(aad, pnBytes[:pnLen]...)

	nonce := make([]byte, 12)
	copy(nonce, iv)
	for i := 0; i < pnLen; i++ {
		nonce[12-pnLen+i] ^= pnBytes[i]
	}

	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, false
	}
	plaintext, err := gcm.Open(nil, nonce, datagram[pnOffset+pnLen:pnOffset+int(remLen)], aad)
	if err != nil {
		return nil, false
	}

	out := &UnpackedInitialPacket{
		DCID:   append([]byte(nil), dcid...),
		SCID:   append([]byte(nil), scid...),
		PktNum: pktNum,
	}
	fpos := 0
	for fpos < len(plaintext) {
		ft := plaintext[fpos]
		if ft == 0x00 || ft == 0x01 {
			fpos++
			continue
		}
		if ft == 0x06 {
			fpos++
			coff, np, err := DecodeVarint(plaintext, fpos)
			if err != nil {
				return nil, false
			}
			clen, np2, err := DecodeVarint(plaintext, np)
			if err != nil || uint64(np2)+clen > uint64(len(plaintext)) {
				return nil, false
			}
			out.CryptoOffset = coff
			out.CryptoData = append([]byte(nil), plaintext[np2:np2+int(clen)]...)
			fpos = np2 + int(clen)
		} else {
			break
		}
	}
	return out, true
}

// PackShortHeader1RTT appends a QUIC Short-Header 1-RTT/0-RTT packet onto `dst` using AES-256-GCM + AES-ECB HP.
func PackShortHeader1RTT(dst []byte, dcid8 [CIDLen]byte, pktNum uint32, innerFrames []byte, suite *qcrypto.TrafficCipherSuite, is0RTT bool) ([]byte, error) {
	firstByte := byte(0x43)
	if is0RTT {
		firstByte = 0x47
	}
	// Ensure >= 4 bytes plaintext so 4 + 16(GCM tag) >= 20 bytes for RFC 9001 HP sample
	if len(innerFrames) < 4 {
		padded := make([]byte, 4)
		copy(padded, innerFrames)
		innerFrames = padded
	}

	var aad [1 + CIDLen + 4]byte
	aad[0] = firstByte
	copy(aad[1:1+CIDLen], dcid8[:])
	binary.BigEndian.PutUint32(aad[1+CIDLen:], pktNum)

	start := len(dst)
	dst = append(dst, aad[:]...)
	dst = suite.SealPayload(dst, uint64(pktNum), aad[:], innerFrames)

	cipherSlice := dst[start+1+CIDLen+4:]
	mask, err := suite.HeaderMask(cipherSlice[:16])
	if err != nil {
		return nil, err
	}
	dst[start] ^= mask[0] & 0x1F
	pnOff := start + 1 + CIDLen
	for i := 0; i < 4; i++ {
		dst[pnOff+i] ^= mask[1+i]
	}
	return dst, nil
}

// UnpackShortHeader1RTT removes header protection and opens AEAD into `plainDst[:0]`.
func UnpackShortHeader1RTT(plainDst []byte, datagram []byte, suite *qcrypto.TrafficCipherSuite) (dcid8 [CIDLen]byte, pktNum uint32, is0RTT bool, plaintext []byte, ok bool) {
	if len(datagram) < 1+CIDLen+4+20 || (datagram[0]&0xC0) != 0x40 {
		return dcid8, 0, false, nil, false
	}
	copy(dcid8[:], datagram[1:1+CIDLen])
	pnOff := 1 + CIDLen
	mask, err := suite.HeaderMask(datagram[pnOff+4 : pnOff+20])
	if err != nil {
		return dcid8, 0, false, nil, false
	}
	unprotFirst := datagram[0] ^ (mask[0] & 0x1F)
	if (unprotFirst & 0x03) != 0x03 {
		return dcid8, 0, false, nil, false
	}
	is0RTT = (unprotFirst & 0x04) != 0

	var aad [1 + CIDLen + 4]byte
	aad[0] = unprotFirst
	copy(aad[1:1+CIDLen], dcid8[:])
	for i := 0; i < 4; i++ {
		aad[1+CIDLen+i] = datagram[pnOff+i] ^ mask[1+i]
	}
	pktNum = binary.BigEndian.Uint32(aad[1+CIDLen:])

	pt, err := suite.OpenPayload(plainDst[:0], uint64(pktNum), aad[:], datagram[pnOff+4:])
	if err != nil {
		return dcid8, 0, false, nil, false
	}
	return dcid8, pktNum, is0RTT, pt, true
}

// BuildH3PostHandshakeMimicFrames returns authentic-sized HTTP/3 SETTINGS & NewSessionTicket decoy padding frames.
func BuildH3PostHandshakeMimicFrames() [][]byte {
	var r [2]byte
	_, _ = rand.Read(r[:])
	h3SettingsLen := 42 + int(r[0]%18)
	nstLen := 236 + int(r[1]%32)
	return [][]byte{
		make([]byte, h3SettingsLen), // All-zero PADDING (0x00) frames
		make([]byte, nstLen),
	}
}

var ErrMalformedFrame = errors.New("wire: malformed inner frame")
