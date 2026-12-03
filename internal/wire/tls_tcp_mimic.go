package wire

import (
	"crypto/rand"
	"encoding/binary"
	"io"
)

const (
	TLSRecordChangeCipherSpec byte = 0x14
	TLSRecordHandshake        byte = 0x16
	TLSRecordApplicationData  byte = 0x17
	MaxTLSRecordPayload            = 16384
)

// WrapTLSRecord wraps `payload` inside a standard 5-byte TLS 1.2/1.3 record header `[contentType][0x03][minor][len_u16]`.
func WrapTLSRecord(contentType, minorVer byte, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = contentType
	out[1] = 0x03
	out[2] = minorVer
	binary.BigEndian.PutUint16(out[3:5], uint16(len(payload)))
	copy(out[5:], payload)
	return out
}

// BuildTCPServerHandshakeFlight encodes an authentic-looking TLS 1.3 TCP ServerHello + ChangeCipherSpec +
// encrypted Certificate/CertificateVerify/Finished ApplicationData record (~2.3 KB) for TCP fallback mode.
func BuildTCPServerHandshakeFlight(serverHello []byte) []byte {
	shRec := WrapTLSRecord(TLSRecordHandshake, 0x03, serverHello)
	ccsRec := []byte{TLSRecordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01}

	var jitter [1]byte
	_, _ = rand.Read(jitter[:])
	certFlightLen := 2280 + int(jitter[0]) // Realistic 2-cert ECDSA chain + Finished encrypted record
	encCertBody := make([]byte, certFlightLen)
	_, _ = rand.Read(encCertBody)
	// First decrypted-equivalent inner sentinel is irrelevant because TCP peer skips non-0x4x records!
	// Ensure first byte of encCertBody does NOT accidentally match Short-Header `01xxxxxx` (`&0xC0 == 0x40`)
	encCertBody[0] &= 0x3F
	certRec := WrapTLSRecord(TLSRecordApplicationData, 0x03, encCertBody)

	flight := make([]byte, 0, len(shRec)+len(ccsRec)+len(certRec))
	flight = append(flight, shRec...)
	flight = append(flight, ccsRec...)
	flight = append(flight, certRec...)
	return flight
}

// ReadInitialTLSClientHelloWithCapture reads from `r` while recording EVERY raw byte read into `captured`.
// If `r` is an HTTP GET probe, SSH banner, or invalid TLS record, `(nil, captured, false)` is returned so
// the caller can transparently splice `captured` + `r` to the real HTTPS upstream without losing a single byte!
func ReadInitialTLSClientHelloWithCapture(r io.Reader) (hsBody []byte, captured []byte, ok bool) {
	hdr := make([]byte, 5)
	n, err := io.ReadFull(r, hdr)
	captured = append(captured, hdr[:n]...)
	if err != nil || n < 5 {
		return nil, captured, false
	}
	if hdr[0] != TLSRecordHandshake || hdr[1] != 0x03 || hdr[2] > 0x04 {
		return nil, captured, false
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 42 || recLen > 8192 {
		return nil, captured, false
	}
	body := make([]byte, recLen)
	bn, err := io.ReadFull(r, body)
	captured = append(captured, body[:bn]...)
	if err != nil || bn < recLen {
		return nil, captured, false
	}
	return body, captured, true
}

// ReadTLSRecord reads one TLS record from `r` into `buf` (growing if needed) and returns `(contentType, payload, err)`.
func ReadTLSRecord(r io.Reader, scratch []byte) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	if hdr[1] != 0x03 {
		return 0, nil, ErrMalformedFrame
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen > MaxTLSRecordPayload+512 {
		return 0, nil, ErrMalformedFrame
	}
	var dst []byte
	if cap(scratch) >= recLen {
		dst = scratch[:recLen]
	} else {
		dst = make([]byte, recLen)
	}
	if _, err := io.ReadFull(r, dst); err != nil {
		return 0, nil, err
	}
	return hdr[0], dst, nil
}
