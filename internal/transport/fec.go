package transport

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
)

func xorInto(dst, src []byte) []byte {
	if len(dst) < len(src) {
		grown := make([]byte, len(src))
		copy(grown, dst)
		dst = grown
	}
	for i := 0; i < len(src); i++ {
		dst[i] ^= src[i]
	}
	return dst
}

// EncodeFECMember prepends the 6-byte `[groupID:u32][memberIdx:u8][groupK:u8]` header onto `dst`.
func EncodeFECMember(dst []byte, groupID uint32, memberIdx, groupK uint8, innerPayload []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, groupID)
	dst = append(dst, memberIdx, groupK)
	return append(dst, innerPayload...)
}

// DecodeFECMember extracts `(groupID, memberIdx, groupK, innerPayload, ok)` from `tagged`.
func DecodeFECMember(tagged []byte) (uint32, uint8, uint8, []byte, bool) {
	if len(tagged) < 6 {
		return 0, 0, 0, nil, false
	}
	gid := binary.BigEndian.Uint32(tagged[:4])
	return gid, tagged[4], tagged[5], tagged[6:], true
}

// ParityOutput holds an emitted XOR parity payload ready to wrap in `FTFECParity`.
type ParityOutput struct {
	GroupID    uint32
	GroupK     uint8
	XORPayload []byte
}

// FECEncoder accumulates up to `K` blocks and supports `12ms` burst-tail partial group flushing.
type FECEncoder struct {
	mu       sync.Mutex
	defaultK uint8
	groupID  uint32
	members  [][]byte
}

// NewFECEncoder creates a block XOR-Parity encoder with group size `k` in [2..16].
func NewFECEncoder(k int) *FECEncoder {
	if k < 2 {
		k = 2
	} else if k > 16 {
		k = 16
	}
	return &FECEncoder{
		defaultK: uint8(k),
		groupID:  1,
		members:  make([][]byte, 0, k),
	}
}

// Push records `innerFrames` and returns `(groupID, memberIdx, nominalK, optionalParity)`.
func (e *FECEncoder) Push(innerFrames []byte) (uint32, uint8, uint8, *ParityOutput) {
	e.mu.Lock()
	defer e.mu.Unlock()

	gid := e.groupID
	idx := uint8(len(e.members))
	framed := make([]byte, 2+len(innerFrames))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(innerFrames)))
	copy(framed[2:], innerFrames)
	e.members = append(e.members, framed)

	if uint8(len(e.members)) >= e.defaultK {
		return gid, idx, e.defaultK, e.emitLocked()
	}
	return gid, idx, e.defaultK, nil
}

// FlushPartial emits a parity packet for `< K` trailing blocks when a burst goes idle.
func (e *FECEncoder) FlushPartial() *ParityOutput {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.members) == 0 {
		return nil
	}
	return e.emitLocked()
}

func (e *FECEncoder) emitLocked() *ParityOutput {
	gid := e.groupID
	actualK := uint8(len(e.members))
	var acc []byte
	for _, m := range e.members {
		acc = xorInto(acc, m)
	}
	clear(e.members)
	e.members = e.members[:0]
	e.groupID++
	if e.groupID == 0 {
		e.groupID = 1
	}
	return &ParityOutput{
		GroupID:    gid,
		GroupK:     actualK,
		XORPayload: acc,
	}
}

type fecGroupSlot struct {
	groupID   uint32
	nominalK  uint8
	actualK   uint8
	hasParity bool
	completed bool
	parity    []byte
	received  [16][]byte
	recvCount uint8
}

// FECDecoder reconstructs single-packet losses across a bounded 256-slot ring buffer in 0 extra RTT.
type FECDecoder struct {
	mu        sync.Mutex
	slots     [256]fecGroupSlot
	recovered atomic.Uint64
}

// NewFECDecoder initializes a bounded zero-leak FEC decoder.
func NewFECDecoder() *FECDecoder {
	return &FECDecoder{}
}

// RecoveredPackets returns total packets recovered via 0-RTT FEC without retransmission.
func (d *FECDecoder) RecoveredPackets() uint64 {
	return d.recovered.Load()
}

func (d *FECDecoder) getSlotLocked(groupID uint32, nominalK uint8) *fecGroupSlot {
	slot := &d.slots[groupID&0xFF]
	if slot.groupID != groupID {
		*slot = fecGroupSlot{
			groupID:  groupID,
			nominalK: nominalK,
		}
	}
	return slot
}

// OnMember registers a received data member and returns a recovered sibling payload if completable.
func (d *FECDecoder) OnMember(groupID uint32, memberIdx, nominalK uint8, inner []byte) []byte {
	if memberIdx >= 16 || nominalK == 0 || nominalK > 16 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	slot := d.getSlotLocked(groupID, nominalK)
	if slot.completed {
		return nil
	}
	if slot.received[memberIdx] == nil {
		framed := make([]byte, 2+len(inner))
		binary.BigEndian.PutUint16(framed[:2], uint16(len(inner)))
		copy(framed[2:], inner)
		slot.received[memberIdx] = framed
		slot.recvCount++
	}
	return d.tryRecoverLocked(slot)
}

// OnParity registers an `FTFECParity` frame and returns the missing block if `actualK - 1` arrived.
func (d *FECDecoder) OnParity(groupID uint32, actualK uint8, xorPayload []byte) []byte {
	if actualK == 0 || actualK > 16 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	slot := d.getSlotLocked(groupID, actualK)
	if slot.completed {
		return nil
	}
	slot.actualK = actualK
	slot.hasParity = true
	slot.parity = append(slot.parity[:0], xorPayload...)
	return d.tryRecoverLocked(slot)
}

func (d *FECDecoder) tryRecoverLocked(slot *fecGroupSlot) []byte {
	effK := slot.nominalK
	if slot.actualK > 0 {
		effK = slot.actualK
	}
	if slot.recvCount >= effK {
		slot.completed = true
		return nil
	}
	if slot.hasParity && slot.recvCount == effK-1 {
		acc := append([]byte(nil), slot.parity...)
		for i := uint8(0); i < effK; i++ {
			if slot.received[i] != nil {
				acc = xorInto(acc, slot.received[i])
			}
		}
		slot.completed = true
		if len(acc) < 2 {
			return nil
		}
		origLen := int(binary.BigEndian.Uint16(acc[:2]))
		if 2+origLen > len(acc) {
			return nil
		}
		d.recovered.Add(1)
		return acc[2 : 2+origLen]
	}
	return nil
}
