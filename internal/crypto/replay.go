// Package crypto implements QVeil's NIST FIPS 203 ML-KEM-768 + X25519 (RFC 10024)
// certless Reality-H3 handshake, directional AEAD + Header Protection, and sharded anti-replay.
package crypto

import (
	"sync"
	"time"
)

const (
	// AuthClockSkewMs allows +/- 120 seconds clock drift on ClientHello session_id tokens.
	AuthClockSkewMs = 120_000
	replayShards    = 32
	perShardCap     = 1024
)

type replayEntry struct {
	token [32]byte
	tsMs  int64
}

type replayShard struct {
	mu   sync.Mutex
	seen map[[32]byte]int64
	ring [perShardCap]replayEntry
	head int
	size int
}

// ReplayFilter is a 32-way lock-sharded bounded O(1) anti-replay cache for Flight-1 & 0-RTT tokens.
type ReplayFilter struct {
	windowMs int64
	shards   [replayShards]replayShard
}

// NewReplayFilter creates a sharded anti-replay filter with bounded memory (~1 MiB max).
func NewReplayFilter(windowMs int64) *ReplayFilter {
	if windowMs <= 0 {
		windowMs = AuthClockSkewMs
	}
	rf := &ReplayFilter{windowMs: windowMs}
	for i := range rf.shards {
		rf.shards[i].seen = make(map[[32]byte]int64, perShardCap)
	}
	return rf
}

// CheckAndRecord returns true iff `token` is within `+/- windowMs` of `nowMs` and has not been seen before.
func (rf *ReplayFilter) CheckAndRecord(token [32]byte, tsMs, nowMs int64) bool {
	if nowMs == 0 {
		nowMs = time.Now().UnixMilli()
	}
	diff := nowMs - tsMs
	if diff < 0 {
		diff = -diff
	}
	if diff > rf.windowMs {
		return false
	}

	sh := &rf.shards[token[0]&(replayShards-1)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	if prevTs, exists := sh.seen[token]; exists {
		if nowMs-prevTs <= rf.windowMs*2 {
			return false
		}
	}

	if sh.size == perShardCap {
		evict := sh.ring[sh.head]
		delete(sh.seen, evict.token)
	} else {
		sh.size++
	}
	sh.ring[sh.head] = replayEntry{token: token, tsMs: tsMs}
	sh.head = (sh.head + 1) % perShardCap
	sh.seen[token] = nowMs
	return true
}
