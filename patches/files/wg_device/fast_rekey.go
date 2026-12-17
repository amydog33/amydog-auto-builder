package device

import (
	"sync"
	"time"
)

var (
	wgFastHealMu   sync.RWMutex
	wgFastHealDevs = map[*Device]struct{}{}
)

// RegisterFastHealDevice 由 Device 初始化阶段绑定，确保多节点各自独立管理
func RegisterFastHealDevice(d *Device) {
	if d == nil {
		return
	}
	wgFastHealMu.Lock()
	wgFastHealDevs[d] = struct{}{}
	wgFastHealMu.Unlock()
}

func snapshotFastHealDevices(target *Device) []*Device {
	if target != nil {
		if target.isClosed() {
			wgFastHealMu.Lock()
			delete(wgFastHealDevs, target)
			wgFastHealMu.Unlock()
			return nil
		}
		return []*Device{target}
	}
	wgFastHealMu.RLock()
	devs := make([]*Device, 0, len(wgFastHealDevs))
	for d := range wgFastHealDevs {
		devs = append(devs, d)
	}
	wgFastHealMu.RUnlock()
	return devs
}

// TriggerFastHandshake 按实例触发快速重握（target 非空时严格仅作用于该 Device）
func TriggerFastHandshake(target *Device) bool {
	devs := snapshotFastHealDevices(target)
	triggered := false
	for _, d := range devs {
		if d.isClosed() {
			wgFastHealMu.Lock()
			delete(wgFastHealDevs, d)
			wgFastHealMu.Unlock()
			continue
		}
		d.peers.RLock()
		for _, peer := range d.peers.keyMap {
			peer.handshake.mutex.Lock()
			if !peer.handshake.lastSentHandshake.IsZero() {
				since := time.Since(peer.handshake.lastSentHandshake)
				if since >= 2*time.Second && since < RekeyTimeout {
					peer.handshake.lastSentHandshake = time.Now().Add(-RekeyTimeout - 100*time.Millisecond)
				}
			}
			peer.handshake.mutex.Unlock()
			peer.SendHandshakeInitiation(false)
			triggered = true
		}
		d.peers.RUnlock()
	}
	return triggered
}

// ForceHandshakeAfterBackoff 供退避到期或路由变更唤醒指定 Device 重握
func ForceHandshakeAfterBackoff(target *Device) bool {
	devs := snapshotFastHealDevices(target)
	triggered := false
	for _, d := range devs {
		if d.isClosed() {
			wgFastHealMu.Lock()
			delete(wgFastHealDevs, d)
			wgFastHealMu.Unlock()
			continue
		}
		d.peers.RLock()
		for _, peer := range d.peers.keyMap {
			peer.handshake.mutex.Lock()
			peer.handshake.lastSentHandshake = time.Now().Add(-RekeyTimeout - 100*time.Millisecond)
			peer.handshake.mutex.Unlock()
			peer.SendHandshakeInitiation(false)
			triggered = true
		}
		d.peers.RUnlock()
	}
	return triggered
}

type wgRxLossState struct {
	dev        *Device
	nextBase   uint64
	curActive  bool
	curStart   time.Time
	curBase    uint64
	curMax     uint64
	curRx      uint64
	hasPrev    bool
	prevBase   uint64
	prevMax    uint64
	prevRx     uint64
	prevMissed uint64
	prevAt     time.Time
	lastAuthAt time.Time
}

var (
	wgRxLossMu   sync.Mutex
	wgRxLossByKP = map[*Keypair]*wgRxLossState{}
)

func RecordAuthenticatedRx(d *Device, kp *Keypair, counter uint64) {
	if d == nil || kp == nil {
		return
	}
	now := time.Now()
	wgRxLossMu.Lock()
	defer wgRxLossMu.Unlock()
	if len(wgRxLossByKP) > 64 {
		for k, oldSt := range wgRxLossByKP {
			if k != kp && (oldSt.dev == nil || oldSt.dev.isClosed() || now.Sub(oldSt.lastAuthAt) > 30*time.Second) {
				delete(wgRxLossByKP, k)
			}
		}
	}
	st := wgRxLossByKP[kp]
	if st == nil {
		st = &wgRxLossState{
			dev:        d,
			nextBase:   counter,
			curActive:  true,
			curStart:   now,
			curBase:    counter,
			curMax:     counter,
			curRx:      1,
			lastAuthAt: now,
		}
		wgRxLossByKP[kp] = st
		return
	}
	st.dev = d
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
		if st.curRx >= 4 && st.curMax >= st.curBase {
			exp := st.curMax - st.curBase + 1
			miss := uint64(0)
			if exp > st.curRx {
				miss = exp - st.curRx
			}
			st.hasPrev = true
			st.prevBase = st.curBase
			st.prevMax = st.curMax
			st.prevRx = st.curRx
			st.prevMissed = miss
			st.prevAt = now
		} else {
			st.hasPrev = false
		}
		st.nextBase = st.curMax + 1
		st.curActive = false
		st.curRx = 0
		st.curStart = now
	}
}

// GetRxLossSnapshot 按指定 Device 隔离统计最近 2.5s~6s 认证后下行缺包率
func GetRxLossSnapshot(target *Device) (rx uint64, missed uint64, lossPct int, fresh bool) {
	if target != nil && target.isClosed() {
		return 0, 0, 0, false
	}
	now := time.Now()
	wgRxLossMu.Lock()
	defer wgRxLossMu.Unlock()
	var totRx, totMissed uint64
	for kp, st := range wgRxLossByKP {
		if st.dev == nil || st.dev.isClosed() || (now.Sub(st.lastAuthAt) > 15*time.Second && (!st.hasPrev || now.Sub(st.prevAt) > 15*time.Second)) {
			delete(wgRxLossByKP, kp)
			continue
		}
		if target != nil && st.dev != target {
			continue
		}
		if st.hasPrev && now.Sub(st.prevAt) <= 6*time.Second && (st.prevRx+st.prevMissed) > 0 {
			totRx += st.prevRx
			totMissed += st.prevMissed
		} else if st.curActive && st.curRx >= 10 && !st.curStart.IsZero() && now.Sub(st.curStart) >= 2200*time.Millisecond && st.curMax >= st.curBase {
			exp := st.curMax - st.curBase + 1
			miss := uint64(0)
			if exp > st.curRx {
				miss = exp - st.curRx
			}
			totRx += st.curRx
			totMissed += miss
		}
	}
	if totRx+totMissed > 0 {
		exp := totRx + totMissed
		return totRx, totMissed, int(totMissed * 100 / exp), true
	}
	return 0, 0, 0, false
}
