// Package wire implements RFC 9000/9001 QUIC v1 packet protection, TLS 1.3 h3 ClientHello/ServerHello
// encoding, compact multiplexed inner frames, and TLS-in-TLS traffic shaping.
package wire

import (
	"encoding/binary"
	"errors"
)

var ErrTruncatedVarint = errors.New("wire: truncated QUIC varint")

// AppendVarint appends an RFC 9000 Section 16 variable-length integer to `dst` with zero heap allocations.
func AppendVarint(dst []byte, v uint64) []byte {
	switch {
	case v <= 63:
		return append(dst, byte(v))
	case v <= 16383:
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], 0x4000|uint16(v))
		return append(dst, b[:]...)
	case v <= 1073741823:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], 0x80000000|uint32(v))
		return append(dst, b[:]...)
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], 0xC000000000000000|v)
		return append(dst, b[:]...)
	}
}

// DecodeVarint reads an RFC 9000 varint from `buf[offset:]` and returns `(val, nextOffset, err)`.
func DecodeVarint(buf []byte, offset int) (uint64, int, error) {
	if offset >= len(buf) {
		return 0, offset, ErrTruncatedVarint
	}
	first := buf[offset]
	length := 1 << (first >> 6)
	if offset+length > len(buf) {
		return 0, offset, ErrTruncatedVarint
	}
	switch length {
	case 1:
		return uint64(first & 0x3F), offset + 1, nil
	case 2:
		return uint64(binary.BigEndian.Uint16(buf[offset:offset+2]) & 0x3FFF), offset + 2, nil
	case 4:
		return uint64(binary.BigEndian.Uint32(buf[offset:offset+4]) & 0x3FFFFFFF), offset + 4, nil
	default:
		return binary.BigEndian.Uint64(buf[offset:offset+8]) & 0x3FFFFFFFFFFFFFFF, offset + 8, nil
	}
}
