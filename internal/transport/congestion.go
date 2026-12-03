// Package transport implements QVeil's loss-tolerant Brutal/BBR-Lite congestion control,
// tail-flushed adaptive XOR FEC, and concurrency-safe multiplexed session engine.
package transport

import (
	"math"
	"sync"
	"time"
)

type bwSample struct {
	at  time.Time
	bps float64
}

// CongestionController implements dual-mode Brutal (target Mbps) and BBR-Lite (auto bandwidth) pacing.
type CongestionController struct {
	mu           sync.Mutex
	targetTxMbps float64
	srttMs       float64
	rttVarMs     float64
	minRTTMs     float64
	lossRate     float64
	maxBWBps     float64

	lossRing [128]uint8
	lossIdx  int
	lossCnt  int
	lossSum  int

	bwSamples    []bwSample
	nextSendTime time.Time
}

// NewCongestionController creates a pacer & RTT/loss estimator (`targetTxMbps > 0` selects Brutal mode).
func NewCongestionController(targetTxMbps float64) *CongestionController {
	return &CongestionController{
		targetTxMbps: targetTxMbps,
		srttMs:       60.0,
		rttVarMs:     30.0,
		minRTTMs:     60.0,
		maxBWBps:     2_500_000.0, // 20 Mbps initial bootstrap
		bwSamples:    make([]bwSample, 0, 32),
	}
}

// OnRTTSample updates SRTT, RTTVAR, and windowed minRTT.
func (c *CongestionController) OnRTTSample(rttMs float64) {
	if rttMs < 0.2 {
		rttMs = 0.2
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if rttMs < c.minRTTMs || c.minRTTMs == 60.0 {
		c.minRTTMs = rttMs
	}
	diff := math.Abs(c.srttMs - rttMs)
	c.rttVarMs = 0.75*c.rttVarMs + 0.25*diff
	c.srttMs = 0.875*c.srttMs + 0.125*rttMs
}

// OnPacketOutcome records delivery or loss in a 128-packet sliding ring and updates BBR-Lite max delivery rate.
func (c *CongestionController) OnPacketOutcome(deliveredBytes int, lost bool, elapsed time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	val := uint8(0)
	if lost {
		val = 1
	}
	if c.lossCnt == len(c.lossRing) {
		c.lossSum -= int(c.lossRing[c.lossIdx])
	} else {
		c.lossCnt++
	}
	c.lossRing[c.lossIdx] = val
	c.lossIdx = (c.lossIdx + 1) % len(c.lossRing)
	c.lossSum += int(val)
	if c.lossCnt > 0 {
		c.lossRate = float64(c.lossSum) / float64(c.lossCnt)
	}

	if !lost && deliveredBytes > 0 && elapsed > 100*time.Microsecond {
		now := time.Now()
		bw := float64(deliveredBytes) / elapsed.Seconds()
		c.bwSamples = append(c.bwSamples, bwSample{at: now, bps: bw})
		cutoff := now.Add(-5 * time.Second)
		keep := c.bwSamples[:0]
		peak := 512_000.0
		for _, s := range c.bwSamples {
			if s.at.After(cutoff) {
				keep = append(keep, s)
				if s.bps > peak {
					peak = s.bps
				}
			}
		}
		c.bwSamples = keep
		if peak > c.maxBWBps*0.9 {
			c.maxBWBps = peak
		} else {
			c.maxBWBps *= 0.95
		}
	}
}

// ObservedLossRate returns the sliding-window packet loss ratio in [0.0, 1.0].
func (c *CongestionController) ObservedLossRate() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lossRate
}

func (c *CongestionController) pacingRateLocked() float64 {
	if c.targetTxMbps > 0 {
		baseBps := (c.targetTxMbps * 1_000_000.0) / 8.0
		denom := 1.0 - c.lossRate
		if denom < 0.74 {
			denom = 0.74
		}
		bloatGuard := 1.0
		minFloor := c.minRTTMs
		if minFloor < 5.0 {
			minFloor = 5.0
		}
		if c.srttMs > 2.8*minFloor {
			bloatGuard = 0.75
		}
		return (baseBps / denom) * bloatGuard
	}
	rate := c.maxBWBps * 1.20
	if rate < 512_000.0 {
		rate = 512_000.0
	}
	return rate
}

// RTO returns the adaptive retransmission timeout bounded to [35ms, 1500ms].
func (c *CongestionController) RTO() time.Duration {
	c.mu.Lock()
	rtoMs := c.srttMs + math.Max(15.0, 4.0*c.rttVarMs)
	c.mu.Unlock()

	if rtoMs < 35.0 {
		rtoMs = 35.0
	} else if rtoMs > 1500.0 {
		rtoMs = 1500.0
	}
	return time.Duration(rtoMs * float64(time.Millisecond))
}

// ReserveSendDelay computes pacing delay for an outgoing UDP datagram.
func (c *CongestionController) ReserveSendDelay(packetBytes int) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	rate := c.pacingRateLocked()
	gap := time.Duration(float64(packetBytes) / rate * float64(time.Second))
	if !c.nextSendTime.After(now) {
		c.nextSendTime = now.Add(gap)
		return 0
	}
	delay := c.nextSendTime.Sub(now)
	c.nextSendTime = c.nextSendTime.Add(gap)
	if delay < time.Millisecond {
		return 0
	}
	return delay
}
