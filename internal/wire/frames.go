package wire

import (
	"encoding/binary"
	"net/netip"
	"strconv"
)

const (
	FTPadding       byte = 0x00
	FTPing          byte = 0x01
	FTPong          byte = 0x02
	FTNewConnID     byte = 0x04
	FTRetireConnID  byte = 0x05
	FTConnectTCP    byte = 0x10
	FTStreamData    byte = 0x11
	FTStreamAck     byte = 0x12
	FTStreamRst     byte = 0x13
	FTUDPDatagram   byte = 0x30
	FTFECParity     byte = 0x31
	FTConnClose     byte = 0xFE

	ATYPIPv4   byte = 0x01
	ATYPDomain byte = 0x03
	ATYPIPv6   byte = 0x04

	StreamFlagFIN   byte = 0x01
	StreamFlagSynOK byte = 0x02
)

// AppendAddress appends SOCKS5/MASQUE compact `[ATYP][ADDR][PORT]` encoding onto `dst`.
func AppendAddress(dst []byte, host string, port uint16) []byte {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			a4 := ip.As4()
			dst = append(dst, ATYPIPv4)
			dst = append(dst, a4[:]...)
		} else {
			a16 := ip.As16()
			dst = append(dst, ATYPIPv6)
			dst = append(dst, a16[:]...)
		}
	} else {
		if len(host) > 255 {
			host = host[:255]
		}
		dst = append(dst, ATYPDomain, byte(len(host)))
		dst = append(dst, host...)
	}
	return binary.BigEndian.AppendUint16(dst, port)
}

// DecodeAddress parses `[ATYP][ADDR][PORT]` from `buf[offset:]`.
func DecodeAddress(buf []byte, offset int) (host string, port uint16, next int, err error) {
	if offset >= len(buf) {
		return "", 0, offset, ErrMalformedFrame
	}
	atyp := buf[offset]
	offset++
	switch atyp {
	case ATYPIPv4:
		if offset+6 > len(buf) {
			return "", 0, offset, ErrMalformedFrame
		}
		var a4 [4]byte
		copy(a4[:], buf[offset:offset+4])
		host = netip.AddrFrom4(a4).String()
		offset += 4
	case ATYPIPv6:
		if offset+18 > len(buf) {
			return "", 0, offset, ErrMalformedFrame
		}
		var a16 [16]byte
		copy(a16[:], buf[offset:offset+16])
		host = netip.AddrFrom16(a16).String()
		offset += 16
	case ATYPDomain:
		if offset >= len(buf) {
			return "", 0, offset, ErrMalformedFrame
		}
		dlen := int(buf[offset])
		offset++
		if offset+dlen+2 > len(buf) {
			return "", 0, offset, ErrMalformedFrame
		}
		host = string(buf[offset : offset+dlen])
		offset += dlen
	default:
		return "", 0, offset, ErrMalformedFrame
	}
	port = binary.BigEndian.Uint16(buf[offset : offset+2])
	return host, port, offset + 2, nil
}

// JoinHostPortUint16 formats `host:port` cleanly for IPv4, IPv6, and domains.
func JoinHostPortUint16(host string, port uint16) string {
	p := strconv.Itoa(int(port))
	for i := 0; i < len(host); i++ {
		if host[i] == ':' {
			return "[" + host + "]:" + p
		}
	}
	return host + ":" + p
}

// AppendPing appends a `PING` or `PONG` frame.
func AppendPing(dst []byte, tsMicros uint64, isPong bool) []byte {
	ft := FTPing
	if isPong {
		ft = FTPong
	}
	dst = append(dst, ft)
	return binary.BigEndian.AppendUint64(dst, tsMicros)
}

// AppendNewConnID appends an RFC 9000 §9.5 unlinkable spare Connection ID token frame.
func AppendNewConnID(dst []byte, seq uint64, cid [CIDLen]byte) []byte {
	dst = append(dst, FTNewConnID)
	dst = AppendVarint(dst, seq)
	return append(dst, cid[:]...)
}

// AppendRetireConnID notifies the server that an old Connection ID can be retired after path migration.
func AppendRetireConnID(dst []byte, cid [CIDLen]byte) []byte {
	dst = append(dst, FTRetireConnID)
	return append(dst, cid[:]...)
}

// AppendConnectTCP appends a `CONNECT_TCP` frame with optional coalesced initial payload.
func AppendConnectTCP(dst []byte, streamID uint64, host string, port uint16, initData []byte) []byte {
	dst = append(dst, FTConnectTCP)
	dst = AppendVarint(dst, streamID)
	dst = AppendAddress(dst, host, port)
	dst = AppendVarint(dst, uint64(len(initData)))
	return append(dst, initData...)
}

// AppendStreamData appends a `STREAM_DATA` frame.
func AppendStreamData(dst []byte, streamID, seq uint64, data []byte, fin, synOK bool) []byte {
	var flags byte
	if fin {
		flags |= StreamFlagFIN
	}
	if synOK {
		flags |= StreamFlagSynOK
	}
	dst = append(dst, FTStreamData)
	dst = AppendVarint(dst, streamID)
	dst = AppendVarint(dst, seq)
	dst = append(dst, flags)
	dst = AppendVarint(dst, uint64(len(data)))
	return append(dst, data...)
}

// AppendStreamAck appends a `STREAM_ACK` frame with 32-bit selective ACK bitmask.
func AppendStreamAck(dst []byte, streamID, cumSeq uint64, sackMask uint32) []byte {
	dst = append(dst, FTStreamAck)
	dst = AppendVarint(dst, streamID)
	dst = AppendVarint(dst, cumSeq)
	return binary.BigEndian.AppendUint32(dst, sackMask)
}

// AppendStreamRst appends a `STREAM_RST` frame.
func AppendStreamRst(dst []byte, streamID, errCode uint64) []byte {
	dst = append(dst, FTStreamRst)
	dst = AppendVarint(dst, streamID)
	return AppendVarint(dst, errCode)
}

// AppendUDPDatagram appends an RFC 9298 aligned `UDP_DATAGRAM` frame.
func AppendUDPDatagram(dst []byte, flowID uint64, fragID uint16, fragIdx, fragTotal uint8, host string, port uint16, payload []byte) []byte {
	dst = append(dst, FTUDPDatagram)
	dst = AppendVarint(dst, flowID)
	dst = binary.BigEndian.AppendUint16(dst, fragID)
	dst = append(dst, fragIdx, fragTotal)
	dst = AppendAddress(dst, host, port)
	dst = AppendVarint(dst, uint64(len(payload)))
	return append(dst, payload...)
}

// AppendFECParity appends an `FEC_PARITY` block recovery frame.
func AppendFECParity(dst []byte, groupID uint32, groupK uint8, xorPayload []byte) []byte {
	dst = append(dst, FTFECParity)
	dst = binary.BigEndian.AppendUint32(dst, groupID)
	dst = append(dst, groupK)
	dst = AppendVarint(dst, uint64(len(xorPayload)))
	return append(dst, xorPayload...)
}

// AppendConnClose appends a `CONNECTION_CLOSE` frame.
func AppendConnClose(dst []byte, errCode uint64, reason string) []byte {
	dst = append(dst, FTConnClose)
	dst = AppendVarint(dst, errCode)
	dst = AppendVarint(dst, uint64(len(reason)))
	return append(dst, reason...)
}

// DecodedFrame represents one parsed inner frame from a decrypted QVeil packet.
type DecodedFrame struct {
	Type       byte
	StreamID   uint64
	Seq        uint64
	SackMask   uint32
	Flags      byte
	ErrCode    uint64
	Timestamp  uint64
	ConnID     [CIDLen]byte
	FlowID     uint64
	FragID     uint16
	FragIdx    uint8
	FragTotal  uint8
	FECGroupID uint32
	FECGroupK  uint8
	Host       string
	Port       uint16
	Data       []byte
}

// DecodeFrames parses all non-padding frames from `buf`.
func DecodeFrames(buf []byte, dst []DecodedFrame) ([]DecodedFrame, error) {
	pos := 0
	for pos < len(buf) {
		ft := buf[pos]
		pos++
		if ft == FTPadding {
			continue
		}
		switch ft {
		case FTPing, FTPong:
			if pos+8 > len(buf) {
				return dst, ErrMalformedFrame
			}
			ts := binary.BigEndian.Uint64(buf[pos : pos+8])
			pos += 8
			dst = append(dst, DecodedFrame{Type: ft, Timestamp: ts})

		case FTNewConnID:
			seq, np, err := DecodeVarint(buf, pos)
			if err != nil || np+CIDLen > len(buf) {
				return dst, ErrMalformedFrame
			}
			var cid [CIDLen]byte
			copy(cid[:], buf[np:np+CIDLen])
			pos = np + CIDLen
			dst = append(dst, DecodedFrame{Type: FTNewConnID, Seq: seq, ConnID: cid})

		case FTRetireConnID:
			if pos+CIDLen > len(buf) {
				return dst, ErrMalformedFrame
			}
			var cid [CIDLen]byte
			copy(cid[:], buf[pos:pos+CIDLen])
			pos += CIDLen
			dst = append(dst, DecodedFrame{Type: FTRetireConnID, ConnID: cid})

		case FTConnectTCP:
			sid, np, err := DecodeVarint(buf, pos)
			if err != nil {
				return dst, err
			}
			host, port, np2, err := DecodeAddress(buf, np)
			if err != nil {
				return dst, err
			}
			ilen, np3, err := DecodeVarint(buf, np2)
			if err != nil || uint64(np3)+ilen > uint64(len(buf)) {
				return dst, ErrMalformedFrame
			}
			var initCopy []byte
			if ilen > 0 {
				initCopy = append([]byte(nil), buf[np3:np3+int(ilen)]...)
			}
			pos = np3 + int(ilen)
			dst = append(dst, DecodedFrame{
				Type:     FTConnectTCP,
				StreamID: sid,
				Host:     host,
				Port:     port,
				Data:     initCopy,
			})

		case FTStreamData:
			sid, np, err := DecodeVarint(buf, pos)
			if err != nil {
				return dst, err
			}
			seq, np2, err := DecodeVarint(buf, np)
			if err != nil || np2 >= len(buf) {
				return dst, ErrMalformedFrame
			}
			flags := buf[np2]
			dlen, np3, err := DecodeVarint(buf, np2+1)
			if err != nil || uint64(np3)+dlen > uint64(len(buf)) {
				return dst, ErrMalformedFrame
			}
			var dataCopy []byte
			if dlen > 0 {
				dataCopy = append([]byte(nil), buf[np3:np3+int(dlen)]...)
			}
			pos = np3 + int(dlen)
			dst = append(dst, DecodedFrame{
				Type:     FTStreamData,
				StreamID: sid,
				Seq:      seq,
				Flags:    flags,
				Data:     dataCopy,
			})

		case FTStreamAck:
			sid, np, err := DecodeVarint(buf, pos)
			if err != nil {
				return dst, err
			}
			cumSeq, np2, err := DecodeVarint(buf, np)
			if err != nil || np2+4 > len(buf) {
				return dst, ErrMalformedFrame
			}
			mask := binary.BigEndian.Uint32(buf[np2 : np2+4])
			pos = np2 + 4
			dst = append(dst, DecodedFrame{
				Type:     FTStreamAck,
				StreamID: sid,
				Seq:      cumSeq,
				SackMask: mask,
			})

		case FTStreamRst:
			sid, np, err := DecodeVarint(buf, pos)
			if err != nil {
				return dst, err
			}
			code, np2, err := DecodeVarint(buf, np)
			if err != nil {
				return dst, err
			}
			pos = np2
			dst = append(dst, DecodedFrame{
				Type:     FTStreamRst,
				StreamID: sid,
				ErrCode:  code,
			})

		case FTUDPDatagram:
			fid, np, err := DecodeVarint(buf, pos)
			if err != nil || np+4 > len(buf) {
				return dst, ErrMalformedFrame
			}
			fragID := binary.BigEndian.Uint16(buf[np : np+2])
			fragIdx := buf[np+2]
			fragTotal := buf[np+3]
			host, port, np2, err := DecodeAddress(buf, np+4)
			if err != nil {
				return dst, err
			}
			plen, np3, err := DecodeVarint(buf, np2)
			if err != nil || uint64(np3)+plen > uint64(len(buf)) {
				return dst, ErrMalformedFrame
			}
			payload := append([]byte(nil), buf[np3:np3+int(plen)]...)
			pos = np3 + int(plen)
			dst = append(dst, DecodedFrame{
				Type:      FTUDPDatagram,
				FlowID:    fid,
				FragID:    fragID,
				FragIdx:   fragIdx,
				FragTotal: fragTotal,
				Host:      host,
				Port:      port,
				Data:      payload,
			})

		case FTFECParity:
			if pos+5 > len(buf) {
				return dst, ErrMalformedFrame
			}
			gid := binary.BigEndian.Uint32(buf[pos : pos+4])
			gk := buf[pos+4]
			plen, np, err := DecodeVarint(buf, pos+5)
			if err != nil || uint64(np)+plen > uint64(len(buf)) {
				return dst, ErrMalformedFrame
			}
			xorp := append([]byte(nil), buf[np:np+int(plen)]...)
			pos = np + int(plen)
			dst = append(dst, DecodedFrame{
				Type:       FTFECParity,
				FECGroupID: gid,
				FECGroupK:  gk,
				Data:       xorp,
			})

		case FTConnClose:
			code, np, err := DecodeVarint(buf, pos)
			if err != nil {
				return dst, err
			}
			rlen, np2, err := DecodeVarint(buf, np)
			if err != nil || uint64(np2)+rlen > uint64(len(buf)) {
				return dst, ErrMalformedFrame
			}
			reason := append([]byte(nil), buf[np2:np2+int(rlen)]...)
			pos = np2 + int(rlen)
			dst = append(dst, DecodedFrame{
				Type:    FTConnClose,
				ErrCode: code,
				Data:    reason,
			})

		default:
			return dst, ErrMalformedFrame
		}
	}
	return dst, nil
}
