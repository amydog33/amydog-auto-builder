package device

import (
	"sync"
	"time"
)

// TriggerFastHandshake 只处理发起恢复的隧道，空实例不触发其他节点。
func TriggerFastHandshake(d *Device) bool {
	if d == nil || d.isClosed() {
		return false
	}
	triggered := false
	d.peers.RLock()
	for _, peer := range d.peers.keyMap {
		peer.handshake.mutex.Lock()
		canTrigger := peer.handshake.lastSentHandshake.IsZero()
		if !canTrigger {
			since := time.Since(peer.handshake.lastSentHandshake)
			if since >= RekeyTimeout {
				canTrigger = true
			} else if since >= 1500*time.Millisecond {
				peer.handshake.lastSentHandshake = time.Now().Add(-RekeyTimeout - 100*time.Millisecond)
				canTrigger = true
			}
		}
		peer.handshake.mutex.Unlock()
		if canTrigger {
			peer.SendHandshakeInitiation(false)
			triggered = true
		}
	}
	d.peers.RUnlock()
	return triggered
}

// ForceHandshakeAfterBackoff 供退避到期或路由变更唤醒指定 Device 重握
func ForceHandshakeAfterBackoff(d *Device) bool {
	if d == nil || d.isClosed() {
		return false
	}
	triggered := false
	d.peers.RLock()
	for _, peer := range d.peers.keyMap {
		peer.handshake.mutex.Lock()
		peer.handshake.lastSentHandshake = time.Now().Add(-RekeyTimeout - 100*time.Millisecond)
		peer.handshake.mutex.Unlock()
		peer.SendHandshakeInitiation(false)
		triggered = true
	}
	d.peers.RUnlock()
	return triggered
}

type wgRxLossState struct {
	nextBase     uint64
	curActive    bool
	curStart     time.Time
	curBase      uint64
	curMax       uint64
	curRx        uint64
	hasPrev      bool
	prevConsumed bool
	prevBase     uint64
	prevMax      uint64
	prevRx       uint64
	prevMissed   uint64
	prevAt       time.Time
	lastAuthAt   time.Time
}

// Keep counters and their lock on the owning device. An idle or closed
// tunnel must not be kept alive by a process-wide recovery registry.
type wgRxLossTracker struct {
	mu        sync.Mutex
	byKP      map[*Keypair]*wgRxLossState
	lastSweep time.Time
}

func (r *wgRxLossTracker) reset() {
	r.mu.Lock()
	r.byKP = nil
	r.mu.Unlock()
}

func RecordAuthenticatedRx(d *Device, kp *Keypair, counter uint64) {
	if d == nil || kp == nil {
		return
	}
	r := &d.wgRxLoss
	r.mu.Lock()
	defer r.mu.Unlock()
	if d.isClosed() {
		return
	}
	now := time.Now()
	if r.byKP == nil {
		r.byKP = make(map[*Keypair]*wgRxLossState)
		r.lastSweep = now
	} else if now.Sub(r.lastSweep) >= 15*time.Second {
		r.lastSweep = now
		for k, oldSt := range r.byKP {
			if k != kp && now.Sub(oldSt.lastAuthAt) > 30*time.Second {
				delete(r.byKP, k)
			}
		}
	}
	st := r.byKP[kp]
	if st == nil {
		st = &wgRxLossState{
			nextBase:   counter,
			curActive:  true,
			curStart:   now,
			curBase:    counter,
			curMax:     counter,
			curRx:      1,
			lastAuthAt: now,
		}
		r.byKP[kp] = st
		return
	}
	st.lastAuthAt = now
	if counter < st.nextBase {
		if st.hasPrev && st.prevMissed > 0 && counter >= st.prevBase && counter <= st.prevMax {
			st.prevMissed--
			st.prevRx++
		}
		return
	}
	if !st.curActive {
		st.curActive = true
		st.curStart = now
		st.curBase = st.nextBase
		st.curMax = counter
		st.curRx = 1
	} else {
		if counter > st.curMax {
			st.curMax = counter
		}
		st.curRx++
	}
	if now.Sub(st.curStart) >= 2500*time.Millisecond {
		if st.curRx >= 8 && st.curMax >= st.curBase {
			exp := st.curMax - st.curBase + 1
			miss := uint64(0)
			if exp > st.curRx {
				miss = exp - st.curRx
			}
			st.hasPrev = true
			st.prevConsumed = false
			st.prevBase = st.curBase
			st.prevMax = st.curMax
			st.prevRx = st.curRx
			st.prevMissed = miss
			st.prevAt = now
		} else {
			st.hasPrev = false
			st.prevConsumed = false
		}
		st.nextBase = st.curMax + 1
		st.curActive = false
		st.curRx = 0
		st.curStart = now
	}
}

// GetRxLossSnapshot 按指定 Device 隔离统计最近已闭合 2.5s 窗口的认证后下行缺包率（每窗仅消费一次，杜绝单次突发重复累计误判）
func GetRxLossSnapshot(target *Device) (rx uint64, missed uint64, lossPct int, fresh bool) {
	if target == nil || target.isClosed() {
		return 0, 0, 0, false
	}
	r := &target.wgRxLoss
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	var totRx, totMissed uint64
	for kp, st := range r.byKP {
		if now.Sub(st.lastAuthAt) > 15*time.Second && (!st.hasPrev || now.Sub(st.prevAt) > 15*time.Second) {
			delete(r.byKP, kp)
			continue
		}
		if st.hasPrev && !st.prevConsumed && now.Sub(st.prevAt) <= 6*time.Second && (st.prevRx+st.prevMissed) > 0 {
			totRx += st.prevRx
			totMissed += st.prevMissed
			st.prevConsumed = true
		}
	}
	if totRx+totMissed > 0 {
		exp := totRx + totMissed
		return totRx, totMissed, int(totMissed * 100 / exp), true
	}
	return 0, 0, 0, false
}
