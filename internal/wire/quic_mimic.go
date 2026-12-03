package wire

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	mathrand "math/rand/v2"

	qcrypto "qveil/internal/crypto"
)

const (
	QUICv1Version          uint32 = 0x00000001
	TLSGroupX25519MLKEM768 uint16 = 0x11EC
	TLSGroupX25519         uint16 = 0x001D
	TLSGroupSecp256r1      uint16 = 0x0017
	TLSGroupSecp384r1      uint16 = 0x0018
	CIDLen                        = 8
)

// RFC 8701 GREASE code points shared across cipher suites, groups, versions, and extensions.
var tlsGREASETable = [16]uint16{
	0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a,
	0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
	0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
	0xcaca, 0xdada, 0xeaea, 0xfafa,
}

func randomGREASE(exclude uint16) uint16 {
	for {
		g := tlsGREASETable[mathrand.IntN(len(tlsGREASETable))]
		if g != exclude {
			return g
		}
	}
}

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

// BuildTLS13ClientHello constructs a Chrome-grade HTTP/3 QUIC TLS 1.3 ClientHello
// featuring RFC 8701 GREASE, Chromium extension set, and Fisher-Yates extension shuffling.
func BuildTLS13ClientHello(sni string, clientRandom [32]byte, sessionID [32]byte, keyShare []byte, scid []byte) []byte {
	return buildClientHelloInternal(sni, clientRandom, sessionID, keyShare, scid, true)
}

// BuildTLS13TCPClientHello constructs a Chrome-grade HTTPS (TCP/TLS 1.3 h2+http/1.1) ClientHello
// with GREASE and extension shuffling (omitting QUIC-only transport parameters).
func BuildTLS13TCPClientHello(sni string, clientRandom [32]byte, sessionID [32]byte, keyShare []byte) []byte {
	return buildClientHelloInternal(sni, clientRandom, sessionID, keyShare, nil, false)
}

func buildClientHelloInternal(sni string, clientRandom [32]byte, sessionID [32]byte, keyShare []byte, scid []byte, isQUIC bool) []byte {
	sniBytes := []byte(sni)

	gCipher := randomGREASE(0)
	gExtLead := randomGREASE(0)
	gExtTrail := randomGREASE(gExtLead)
	gGroup := randomGREASE(0)
	gVer := randomGREASE(0)

	// 1. server_name (0x0000)
	extSNI := make([]byte, 0, 9+len(sniBytes))
	extSNI = binary.BigEndian.AppendUint16(extSNI, 0x0000)
	extSNI = binary.BigEndian.AppendUint16(extSNI, uint16(len(sniBytes)+5))
	extSNI = binary.BigEndian.AppendUint16(extSNI, uint16(len(sniBytes)+3))
	extSNI = append(extSNI, 0x00)
	extSNI = binary.BigEndian.AppendUint16(extSNI, uint16(len(sniBytes)))
	extSNI = append(extSNI, sniBytes...)

	// 2. extended_master_secret (0x0017)
	extEMS := []byte{0x00, 0x17, 0x00, 0x00}

	// 3. renegotiation_info (0xff01)
	extReneg := []byte{0xff, 0x01, 0x00, 0x01, 0x00}

	// 4. supported_groups (0x000a): GREASE + X25519MLKEM768 + X25519 + secp256r1 + secp384r1
	extGroups := make([]byte, 0, 16)
	extGroups = binary.BigEndian.AppendUint16(extGroups, 0x000a)
	extGroups = binary.BigEndian.AppendUint16(extGroups, 12)
	extGroups = binary.BigEndian.AppendUint16(extGroups, 10)
	extGroups = binary.BigEndian.AppendUint16(extGroups, gGroup)
	extGroups = binary.BigEndian.AppendUint16(extGroups, TLSGroupX25519MLKEM768)
	extGroups = binary.BigEndian.AppendUint16(extGroups, TLSGroupX25519)
	extGroups = binary.BigEndian.AppendUint16(extGroups, TLSGroupSecp256r1)
	extGroups = binary.BigEndian.AppendUint16(extGroups, TLSGroupSecp384r1)

	// 5. ec_point_formats (0x000b)
	extECPF := []byte{0x00, 0x0b, 0x00, 0x02, 0x01, 0x00}

	// 6. ALPN (0x0010): "h3" for QUIC, "h2" + "http/1.1" for TCP TLS
	var extALPN []byte
	if isQUIC {
		extALPN = []byte{0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '3'}
	} else {
		alpnList := []byte{0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'}
		extALPN = make([]byte, 0, 6+len(alpnList))
		extALPN = binary.BigEndian.AppendUint16(extALPN, 0x0010)
		extALPN = binary.BigEndian.AppendUint16(extALPN, uint16(2+len(alpnList)))
		extALPN = binary.BigEndian.AppendUint16(extALPN, uint16(len(alpnList)))
		extALPN = append(extALPN, alpnList...)
	}

	// 7. status_request / OCSP stapling (0x0005)
	extOCSP := []byte{0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00}

	// 8. signature_algorithms (0x000d): Chromium's standard 8 signature schemes
	extSig := []byte{
		0x00, 0x0d, 0x00, 0x12, 0x00, 0x10,
		0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
		0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x08, 0x07,
	}

	// 9. psk_key_exchange_modes (0x002d)
	extPSKMode := []byte{0x00, 0x2d, 0x00, 0x02, 0x01, 0x01}

	// 10. supported_versions (0x002b): GREASE + TLS 1.3 (0x0304) + TLS 1.2 (0x0303 on TCP)
	var extVers []byte
	if isQUIC {
		extVers = make([]byte, 0, 9)
		extVers = binary.BigEndian.AppendUint16(extVers, 0x002b)
		extVers = binary.BigEndian.AppendUint16(extVers, 5)
		extVers = append(extVers, 4)
		extVers = binary.BigEndian.AppendUint16(extVers, gVer)
		extVers = binary.BigEndian.AppendUint16(extVers, 0x0304)
	} else {
		extVers = make([]byte, 0, 11)
		extVers = binary.BigEndian.AppendUint16(extVers, 0x002b)
		extVers = binary.BigEndian.AppendUint16(extVers, 7)
		extVers = append(extVers, 6)
		extVers = binary.BigEndian.AppendUint16(extVers, gVer)
		extVers = binary.BigEndian.AppendUint16(extVers, 0x0304)
		extVers = binary.BigEndian.AppendUint16(extVers, 0x0303)
	}

	// 11. compress_certificate (0x001b): Brotli (0x0002)
	extCompCert := []byte{0x00, 0x1b, 0x00, 0x03, 0x02, 0x00, 0x02}

	// 12. application_settings / ALPS (0x44cd): Chromium HTTP/3 or HTTP/2 ALPS
	var extALPS []byte
	if isQUIC {
		extALPS = []byte{0x44, 0xcd, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '3'}
	} else {
		extALPS = []byte{0x44, 0xcd, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '2'}
	}

	// 13. key_share (0x0033): GREASE 1-byte share + 0x11EC (1216B X25519MLKEM768)
	ksBodyLen := 4 + 1 + 4 + len(keyShare)
	extKS := make([]byte, 0, 6+ksBodyLen)
	extKS = binary.BigEndian.AppendUint16(extKS, 0x0033)
	extKS = binary.BigEndian.AppendUint16(extKS, uint16(2+ksBodyLen))
	extKS = binary.BigEndian.AppendUint16(extKS, uint16(ksBodyLen))
	extKS = binary.BigEndian.AppendUint16(extKS, gGroup)
	extKS = binary.BigEndian.AppendUint16(extKS, 1)
	extKS = append(extKS, 0x00)
	extKS = binary.BigEndian.AppendUint16(extKS, TLSGroupX25519MLKEM768)
	extKS = binary.BigEndian.AppendUint16(extKS, uint16(len(keyShare)))
	extKS = append(extKS, keyShare...)

	coreExts := [][]byte{
		extSNI, extEMS, extReneg, extGroups, extECPF, extALPN,
		extOCSP, extSig, extPSKMode, extVers, extCompCert, extALPS, extKS,
	}

	if isQUIC {
		// 14. quic_transport_parameters (0x0039) with RFC 9000 §18.1 GREASE parameter
		tp := make([]byte, 0, 64)
		tp = AppendVarint(tp, 0x01) // max_idle_timeout = 30000ms
		tp = AppendVarint(tp, 2)
		tp = binary.BigEndian.AppendUint16(tp, 0x4000|30000)
		tp = AppendVarint(tp, 0x03) // max_udp_payload_size = 1472
		tp = AppendVarint(tp, 2)
		tp = binary.BigEndian.AppendUint16(tp, 0x4000|1472)
		tp = AppendVarint(tp, 0x04) // initial_max_data = 15728640
		tp = AppendVarint(tp, 4)
		tp = binary.BigEndian.AppendUint32(tp, 0x80000000|15728640)
		tp = AppendVarint(tp, 0x05) // initial_max_stream_data_bidi_local = 6291456
		tp = AppendVarint(tp, 4)
		tp = binary.BigEndian.AppendUint32(tp, 0x80000000|6291456)
		tp = AppendVarint(tp, 0x06) // initial_max_stream_data_bidi_remote = 6291456
		tp = AppendVarint(tp, 4)
		tp = binary.BigEndian.AppendUint32(tp, 0x80000000|6291456)
		tp = AppendVarint(tp, 0x08) // initial_max_streams_bidi = 100
		tp = AppendVarint(tp, 2)
		tp = binary.BigEndian.AppendUint16(tp, 0x4000|100)
		tp = AppendVarint(tp, 0x09) // initial_max_streams_uni = 100
		tp = AppendVarint(tp, 2)
		tp = binary.BigEndian.AppendUint16(tp, 0x4000|100)
		tp = AppendVarint(tp, 0x0e) // active_connection_id_limit = 8
		tp = AppendVarint(tp, 1)
		tp = append(tp, 0x08)
		tp = AppendVarint(tp, 0x20) // max_datagram_frame_size = 65535
		tp = AppendVarint(tp, 4)
		tp = binary.BigEndian.AppendUint32(tp, 0x80000000|65535)
		tp = AppendVarint(tp, 0x0f) // initial_source_connection_id
		tp = AppendVarint(tp, uint64(len(scid)))
		tp = append(tp, scid...)
		// GREASE transport parameter: 27 + 31 * N
		greaseTP := uint64(27 + 31*(1+mathrand.IntN(60)))
		tp = AppendVarint(tp, greaseTP)
		tp = AppendVarint(tp, 1)
		tp = append(tp, 0x00)

		extTP := make([]byte, 0, 4+len(tp))
		extTP = binary.BigEndian.AppendUint16(extTP, 0x0039)
		extTP = binary.BigEndian.AppendUint16(extTP, uint16(len(tp)))
		extTP = append(extTP, tp...)
		coreExts = append(coreExts, extTP)
	}

	// Chromium 110+ Fisher-Yates extension order randomization!
	mathrand.Shuffle(len(coreExts), func(i, j int) {
		coreExts[i], coreExts[j] = coreExts[j], coreExts[i]
	})

	leadGREASE := make([]byte, 4)
	binary.BigEndian.PutUint16(leadGREASE[:2], gExtLead)
	trailGREASE := make([]byte, 5)
	binary.BigEndian.PutUint16(trailGREASE[:2], gExtTrail)
	binary.BigEndian.PutUint16(trailGREASE[2:4], 1)

	totalExtBytes := len(leadGREASE) + len(trailGREASE)
	for _, e := range coreExts {
		totalExtBytes += len(e)
	}
	exts := make([]byte, 0, totalExtBytes)
	exts = append(exts, leadGREASE...)
	for _, e := range coreExts {
		exts = append(exts, e...)
	}
	exts = append(exts, trailGREASE...)

	var ciphers []byte
	if isQUIC {
		// QUIC TLS 1.3 cipher suites: GREASE + 0x1301 + 0x1302 + 0x1303
		ciphers = make([]byte, 0, 10)
		ciphers = binary.BigEndian.AppendUint16(ciphers, 8)
		ciphers = binary.BigEndian.AppendUint16(ciphers, gCipher)
		ciphers = append(ciphers, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03)
	} else {
		// Chrome HTTPS TCP cipher suites: GREASE + TLS 1.3 + ECDHE TLS 1.2 suites
		ciphers = make([]byte, 0, 22)
		ciphers = binary.BigEndian.AppendUint16(ciphers, 20)
		ciphers = binary.BigEndian.AppendUint16(ciphers, gCipher)
		ciphers = append(ciphers,
			0x13, 0x01, 0x13, 0x02, 0x13, 0x03,
			0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30,
			0xcc, 0xa9, 0xcc, 0xa8,
		)
	}

	body := make([]byte, 0, 2+32+1+32+len(ciphers)+2+2+len(exts))
	body = append(body, 0x03, 0x03)
	body = append(body, clientRandom[:]...)
	body = append(body, 32)
	body = append(body, sessionID[:]...)
	body = append(body, ciphers...)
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

// ParseTLS13ClientHello parses a reassembled TLS 1.3 ClientHello (tolerating arbitrary extension order & GREASE).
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
	payload = append(payload, 0x06)
	payload = AppendVarint(payload, cryptoOffset)
	payload = AppendVarint(payload, uint64(len(cryptoChunk)))
	payload = append(payload, cryptoChunk...)

	const firstByte byte = 0xC1
	var pnBytes [2]byte
	binary.BigEndian.PutUint16(pnBytes[:], pktNum)

	hdrPrefix := make([]byte, 0, 7+len(dcid)+len(scid))
	hdrPrefix = append(hdrPrefix, firstByte)
	hdrPrefix = binary.BigEndian.AppendUint32(hdrPrefix, QUICv1Version)
	hdrPrefix = append(hdrPrefix, byte(len(dcid)))
	hdrPrefix = append(hdrPrefix, dcid...)
	hdrPrefix = append(hdrPrefix, byte(len(scid)))
	hdrPrefix = append(hdrPrefix, scid...)
	hdrPrefix = append(hdrPrefix, 0x00)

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
	hpBlk.Encrypt(mask[:], ciphertext[2:18])

	out := make([]byte, 0, len(aad)+len(ciphertext))
	out = append(out, firstByte^(mask[0]&0x0F))
	out = append(out, hdrPrefix[1:]...)
	out = append(out, lenVarint[:]...)
	out = append(out, pnBytes[0]^mask[1], pnBytes[1]^mask[2])
	out = append(out, ciphertext...)
	return out, nil
}

// PackQUICHandshakeMimicPacket builds an authentic RFC 9000 §17.2.4 QUIC v1 Long-Header Handshake (`0xE0`)
// packet protected with AES-256-GCM + AES-ECB Header Protection so stateful QUIC DPI observes the
// expected Server EncryptedExtensions/Certificate/Finished (~2.5KB) & Client Finished (~112B) flight!
func PackQUICHandshakeMimicPacket(
	dcid, scid []byte,
	pktNum uint32,
	innerPayloadLen int,
	suite *qcrypto.TrafficCipherSuite,
) ([]byte, error) {
	if innerPayloadLen < 24 {
		innerPayloadLen = 24
	}
	const firstByte byte = 0xE3 // Long Header(1) | Fixed(1) | Handshake(10) | Reserved(00) | PN=4B(11)
	var pnBytes [4]byte
	binary.BigEndian.PutUint32(pnBytes[:], pktNum)

	hdrPrefix := make([]byte, 0, 6+len(dcid)+len(scid))
	hdrPrefix = append(hdrPrefix, firstByte)
	hdrPrefix = binary.BigEndian.AppendUint32(hdrPrefix, QUICv1Version)
	hdrPrefix = append(hdrPrefix, byte(len(dcid)))
	hdrPrefix = append(hdrPrefix, dcid...)
	hdrPrefix = append(hdrPrefix, byte(len(scid)))
	hdrPrefix = append(hdrPrefix, scid...)

	plain := make([]byte, innerPayloadLen)
	_, _ = rand.Read(plain)

	remLen := uint16(4 + len(plain) + 16)
	var lenVarint [2]byte
	binary.BigEndian.PutUint16(lenVarint[:], 0x4000|remLen)

	aad := make([]byte, 0, len(hdrPrefix)+6)
	aad = append(aad, hdrPrefix...)
	aad = append(aad, lenVarint[:]...)
	aad = append(aad, pnBytes[:]...)

	ciphertext := suite.SealPayload(nil, uint64(0x40000000)+uint64(pktNum), aad, plain)
	mask, err := suite.HeaderMask(ciphertext[:16]) // 4-byte PN -> sample starts at ciphertext[0:16]
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, len(aad)+len(ciphertext))
	out = append(out, firstByte^(mask[0]&0x0F))
	out = append(out, hdrPrefix[1:]...)
	out = append(out, lenVarint[:]...)
	for i := 0; i < 4; i++ {
		out = append(out, pnBytes[i]^mask[1+i])
	}
	out = append(out, ciphertext...)
	return out, nil
}

// IsQUICHandshakePacket reports whether `datagram` has the QUIC v1 Long-Header Handshake (`1110xxxx`) bit pattern.
func IsQUICHandshakePacket(datagram []byte) bool {
	return len(datagram) >= 32 && (datagram[0]&0xF0) == 0xE0 && binary.BigEndian.Uint32(datagram[1:5]) == QUICv1Version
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
		make([]byte, h3SettingsLen),
		make([]byte, nstLen),
	}
}

var ErrMalformedFrame = errors.New("wire: malformed inner frame")
