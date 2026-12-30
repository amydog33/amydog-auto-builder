package wireguard

import (
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func wgOriginalMerge(targets, ips []netip.Addr, attempts int, v4, v6 bool) []netip.Addr {
	before := len(targets)
	for _, ip := range ips {
		if (ip.Is4() && v4 || ip.Is6() && v6) && !slices.Contains(targets, ip) {
			targets = append(targets, ip)
		}
	}
	// Prefer new answers over untried stale IPs, keeping the attempted prefix
	// fixed so that an address can never be launched twice.
	if before > attempts && len(targets) > before {
		targets = slices.Concat(targets[:attempts], targets[before:], targets[attempts:before])
	}
	return targets
}

func wgMergeFixture(n int) []netip.Addr {
	ips := make([]netip.Addr, n)
	for i := range ips {
		ips[i] = netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)})
		if i%2 != 0 {
			ips[i] = netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 14: byte(i >> 8), byte(i)})
		}
	}
	return ips
}

func TestWGMergeTargets(t *testing.T) {
	for _, size := range []int{0, 1, 8, 31, 32, 33, 128} {
		base := wgMergeFixture(size)
		fresh := wgMergeFixture(size + 9)
		ips := slices.Concat(fresh, fresh, []netip.Addr{{}})
		snapshot := slices.Clone(ips)
		for k := 0; k <= size; k++ {
			for mask := range 4 {
				v4, v6 := mask&1 != 0, mask&2 != 0
				want := wgOriginalMerge(slices.Clone(base), ips, k, v4, v6)
				got := wgMergeTargets(slices.Clone(base), ips, k, v4, v6)
				if !slices.Equal(got, want) || !slices.Equal(snapshot, ips) {
					t.Fatalf("size=%d attempts=%d mask=%d", size, k, mask)
				}
			}
		}
	}
}

func BenchmarkWGMerge(b *testing.B) {
	for name, n := range map[string]int{"small": 8, "large": 512} {
		ips := wgMergeFixture(n)
		for label, merge := range map[string]func([]netip.Addr, []netip.Addr, int, bool, bool) []netip.Addr{
			"old": wgOriginalMerge,
			"new": wgMergeTargets,
		} {
			b.Run(name+"/"+label, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					merge(nil, ips, 0, true, true)
				}
			})
		}
	}
}

func TestWGInterleaveAnswers(t *testing.T) {
	ips := wgMergeFixture(16)
	var v4, v6 []netip.Addr
	for i := 0; i < len(ips); i += 2 {
		v4 = append(v4, ips[i])
		v6 = append(v6, ips[i+1])
	}
	for a := 0; a <= len(v4); a++ {
		for b := 0; b <= len(v6); b++ {
			var want []netip.Addr
			for i := range max(a, b) {
				if i < a {
					want = append(want, v4[i])
				}
				if i < b {
					want = append(want, v6[i])
				}
			}
			if !slices.Equal(want, wgInterleaveAnswers(v4[:a], v6[:b])) {
				t.Fatalf("v4=%d v6=%d", a, b)
			}
		}
	}
}

func TestWGTargetIndexIsolation(t *testing.T) {
	ips := wgMergeFixture(1024)
	for i := range 16 {
		t.Run("concurrent", func(t *testing.T) {
			t.Parallel()
			for _, n := range []int{512, 33, 513, 128, 512} {
				input := ips[i : i+n]
				if !slices.Equal(wgMergeTargets(nil, input, 0, true, true), input) {
					t.Fatalf("worker=%d size=%d", i, n)
				}
			}
		})
	}
}

func TestWGStaggerTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var timer wgStaggerTimer
		timer.stop() // coordinator exited before any stagger
		start := time.Now()
		first := timer.arm(time.Second)
		time.Sleep(time.Second) // first deadline passes without a receiver
		if next := timer.arm(2 * time.Second); next != first {
			t.Fatal("replaced the timer channel")
		}
		if tick := <-first; tick.Sub(start) != 3*time.Second {
			t.Fatalf("tick arrived at %v", tick.Sub(start))
		}
		timer.arm(time.Second)
		timer.stop()
		time.Sleep(2 * time.Second)
		select {
		case <-first:
			t.Fatal("stopped timer delivered a tick")
		default:
		}
	})
}

func BenchmarkWGStaggerTimer(b *testing.B) {
	b.Run("after", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			for range 4 {
				<-time.After(0)
			}
		}
	})
	b.Run("reuse", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			var timer wgStaggerTimer
			for range 4 {
				<-timer.arm(0)
			}
			timer.stop()
		}
	})
}
