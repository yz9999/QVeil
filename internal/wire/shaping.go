package wire

import (
	"encoding/binary"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
)

const (
	TLSContentHandshake       byte = 0x16
	TLSContentApplicationData byte = 0x17
	MaxInnerSliceBytes             = 1200
)

// InnerTLSInfo summarizes inner TLS 1.2/1.3 record observations inside a proxied TCP write.
type InnerTLSInfo struct {
	IsTLSRecord   bool
	HasHandshake  bool
	IsPureAppData bool
}

// InspectInnerTLS checks whether `data` starts with valid TLS 1.2/1.3 record headers.
func InspectInnerTLS(data []byte) InnerTLSInfo {
	if len(data) < 5 {
		return InnerTLSInfo{}
	}
	pos := 0
	sawAny := false
	sawHS := false
	allApp := true
	for pos+5 <= len(data) {
		ct := data[pos]
		vmaj, vmin := data[pos+1], data[pos+2]
		recLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		if (ct < 0x14 || ct > 0x17) || vmaj != 0x03 || vmin > 0x04 || recLen > 18432 {
			break
		}
		sawAny = true
		if ct == TLSContentHandshake {
			sawHS = true
			allApp = false
		} else if ct != TLSContentApplicationData {
			allApp = false
		}
		if pos+5+recLen > len(data) {
			break
		}
		pos += 5 + recLen
	}
	return InnerTLSInfo{
		IsTLSRecord:   sawAny,
		HasHandshake:  sawHS,
		IsPureAppData: sawAny && allApp && !sawHS,
	}
}

type ruleToken struct {
	checkStop bool
	lo        int
	hi        int
}

// ShapingSchedule stores pre-parsed immutable early-write shaping rules (shared across all streams!).
type ShapingSchedule struct {
	stop  int
	rules map[int][]ruleToken
}

// ParseShapingSchedule compiles an AnyTLS-style shaping spec string once at server startup.
func ParseShapingSchedule(spec string) *ShapingSchedule {
	sched := &ShapingSchedule{
		stop:  8,
		rules: make(map[int][]ruleToken),
	}
	for _, field := range strings.Fields(spec) {
		kv := strings.SplitN(field, "=", 2)
		if len(kv) != 2 {
			continue
		}
		if kv[0] == "stop" {
			if n, err := strconv.Atoi(kv[1]); err == nil && n >= 0 {
				sched.stop = n
			}
			continue
		}
		idx, err := strconv.Atoi(kv[0])
		if err != nil {
			continue
		}
		parts := strings.Split(kv[1], ",")
		toks := make([]ruleToken, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "c" {
				toks = append(toks, ruleToken{checkStop: true})
				continue
			}
			lh := strings.SplitN(p, "-", 2)
			lo, err1 := strconv.Atoi(lh[0])
			hi := lo
			if len(lh) == 2 {
				if v, err2 := strconv.Atoi(lh[1]); err2 == nil {
					hi = v
				}
			}
			if err1 == nil && lo > 0 && hi >= lo {
				toks = append(toks, ruleToken{lo: lo, hi: hi})
			}
		}
		sched.rules[idx] = toks
	}
	return sched
}

// ShapedSegment represents one outgoing slice and its target minimum padded inner frame length.
type ShapedSegment struct {
	Payload        []byte
	TargetMinBytes int
}

// StreamShaper tracks per-stream early-write morphing and XTLS-Vision direct-flow transition.
type StreamShaper struct {
	mu            sync.Mutex
	sched         *ShapingSchedule
	writeIndex    int
	appDataStreak int
	directMode    bool
}

// NewStreamShaper creates a lightweight per-stream shaper referencing a pre-compiled schedule.
func NewStreamShaper(sched *ShapingSchedule) *StreamShaper {
	return &StreamShaper{sched: sched}
}

// DirectMode reports whether the stream has transitioned into zero-padding Vision direct flow.
func (s *StreamShaper) DirectMode() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.directMode
}

// SplitWrite slices `data` into shaped chunks with target padding sizes.
func (s *StreamShaper) SplitWrite(data []byte) []ShapedSegment {
	s.mu.Lock()
	defer s.mu.Unlock()

	obs := InspectInnerTLS(data)
	if obs.HasHandshake {
		s.directMode = false
		s.appDataStreak = 0
	} else if obs.IsPureAppData && s.writeIndex >= 3 {
		s.appDataStreak++
		if s.appDataStreak >= 3 && s.writeIndex >= s.sched.stop {
			s.directMode = true
		}
	}

	idx := s.writeIndex
	s.writeIndex++

	if s.directMode || (idx >= s.sched.stop && !obs.HasHandshake) {
		if len(data) == 0 {
			return nil
		}
		out := make([]ShapedSegment, 0, (len(data)+MaxInnerSliceBytes-1)/MaxInnerSliceBytes)
		for off := 0; off < len(data); off += MaxInnerSliceBytes {
			end := off + MaxInnerSliceBytes
			if end > len(data) {
				end = len(data)
			}
			out = append(out, ShapedSegment{Payload: data[off:end], TargetMinBytes: 0})
		}
		return out
	}

	toks, hasRule := s.sched.rules[idx]
	if !hasRule {
		bucket := 160 + rand.IntN(261)
		if len(data) >= 300 {
			bucket = 480 + rand.IntN(481)
		}
		var out []ShapedSegment
		for off := 0; off < len(data); {
			take := bucket
			if take > MaxInnerSliceBytes {
				take = MaxInnerSliceBytes
			}
			if off+take > len(data) {
				take = len(data) - off
			}
			padTarget := 0
			if off == 0 {
				padTarget = bucket
			}
			out = append(out, ShapedSegment{Payload: data[off : off+take], TargetMinBytes: padTarget})
			off += take
		}
		return out
	}

	var segs []ShapedSegment
	offset := 0
	for _, tok := range toks {
		if tok.checkStop {
			if offset >= len(data) {
				break
			}
			continue
		}
		bucket := tok.lo
		if tok.hi > tok.lo {
			bucket += rand.IntN(tok.hi - tok.lo + 1)
		}
		if bucket > MaxInnerSliceBytes {
			bucket = MaxInnerSliceBytes
		}
		if offset < len(data) {
			sliceCap := bucket - 14
			if sliceCap < 24 {
				sliceCap = 24
			}
			end := offset + sliceCap
			if end > len(data) {
				end = len(data)
			}
			segs = append(segs, ShapedSegment{Payload: data[offset:end], TargetMinBytes: bucket})
			offset = end
		} else {
			segs = append(segs, ShapedSegment{Payload: nil, TargetMinBytes: bucket})
		}
	}

	for offset < len(data) {
		end := offset + MaxInnerSliceBytes
		if end > len(data) {
			end = len(data)
		}
		segs = append(segs, ShapedSegment{Payload: data[offset:end], TargetMinBytes: 0})
		offset = end
	}
	return segs
}

// PadInnerFrames appends `0x00` PADDING bytes onto `dst` up to `targetMinBytes` (capped at 1320B).
func PadInnerFrames(dst []byte, targetMinBytes int) []byte {
	if targetMinBytes > 1320 {
		targetMinBytes = 1320
	}
	if len(dst) >= targetMinBytes {
		return dst
	}
	need := targetMinBytes - len(dst)
	return append(dst, make([]byte, need)...)
}
