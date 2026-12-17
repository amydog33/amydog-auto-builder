package wireguard

import (
	"sync"
	"time"
)

type ewmaHealthTracker struct {
	mu       sync.Mutex
	alpha    float64
	lossRate float64
	rttMs    float64
	samples  int
	lastFail time.Time
}

func (h *ewmaHealthTracker) initLocked() {
	if h.alpha <= 0 || h.alpha >= 1 {
		h.alpha = 0.25
	}
}

func (h *ewmaHealthTracker) RecordSuccess(rtt time.Duration) {
	ms := float64(rtt.Milliseconds())
	if ms < 1 {
		ms = 1
	}
	h.mu.Lock()
	h.initLocked()
	if h.samples == 0 {
		h.rttMs = ms
		h.lossRate = 0.0
	} else {
		h.rttMs = h.alpha*ms + (1.0-h.alpha)*h.rttMs
		h.lossRate = (1.0 - h.alpha) * h.lossRate
	}
	h.samples++
	h.mu.Unlock()
}

func (h *ewmaHealthTracker) RecordFailure(now time.Time) float64 {
	h.mu.Lock()
	h.initLocked()
	if h.samples == 0 {
		h.lossRate = 0.5
	} else {
		h.lossRate = h.alpha*1.0 + (1.0-h.alpha)*h.lossRate
	}
	h.samples++
	h.lastFail = now
	lr := h.lossRate
	h.mu.Unlock()
	return lr
}

func (h *ewmaHealthTracker) Snapshot() (lossRate float64, rtt time.Duration, samples int) {
	h.mu.Lock()
	lr := h.lossRate
	ms := h.rttMs
	n := h.samples
	h.mu.Unlock()
	return lr, time.Duration(ms) * time.Millisecond, n
}

func (h *ewmaHealthTracker) ShouldDegrade() bool {
	h.mu.Lock()
	degraded := h.samples >= 6 && h.lossRate >= 0.45
	h.mu.Unlock()
	return degraded
}
