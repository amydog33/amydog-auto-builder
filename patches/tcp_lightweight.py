import os
import re

from .common import checked_rewrite, install_go_file, write_text_transaction


TCP_PROFILES = {
    # This profile preserves the shipped V5.9.68 TCP policy.
    "stable": {
        "window": "4 << 20",
        "large_window": "8 << 20",
        "shift": 7,
        "held": 4096,
        "initial_cwnd_mss": 48,
        "ack_every_mss": 2,
        "give_up_minutes": 2,
        "syn_rto_ticks": 5,
        "growth_factor": 4,
        "growth_ack_divisor": 8,
        "soft_loss_num": 3,
        "soft_loss_den": 4,
        "soft_loss_floor_mss": 8,
        "rto_floor_mss": 4,
    },
    # More buffering and a larger startup flight are opt-in and intentionally experimental.
    "high-throughput": {
        "window": "8 << 20",
        "large_window": "16 << 20",
        "shift": 8,
        "held": 8192,
        "initial_cwnd_mss": 64,
        "ack_every_mss": 8,
        "give_up_minutes": 2,
        "syn_rto_ticks": 5,
        "growth_factor": 6,
        "growth_ack_divisor": 4,
        "soft_loss_num": 7,
        "soft_loss_den": 8,
        "soft_loss_floor_mss": 8,
        "rto_floor_mss": 4,
    },
    # Keep RFC-like loss backoff and a longer outage tolerance; retain SACK reorder filtering.
    "weak-network": {
        "window": "4 << 20",
        "large_window": "8 << 20",
        "shift": 7,
        "held": 4096,
        "initial_cwnd_mss": 10,
        "ack_every_mss": 2,
        "give_up_minutes": 4,
        "syn_rto_ticks": 10,
        "growth_factor": None,
        "growth_ack_divisor": None,
        "soft_loss_num": None,
        "soft_loss_den": 1,
        "soft_loss_floor_mss": 2,
        "rto_floor_mss": None,
    },
}


def patch_xray_lightweight_tcp_v581(profile="stable"):
    if profile not in TCP_PROFILES:
        raise ValueError(f"Unsupported TCP build profile: {profile!r}")
    settings = TCP_PROFILES[profile]
    profile_marker = f"// [XRAY-BUILD-PROFILE:{profile}]"

    tcplw_path = os.path.join("proxy", "tun", "tcp_lightweight.go")

    with open(tcplw_path, "r", encoding="utf-8") as f:
        code = f.read()

    stack_path = os.path.join(os.path.dirname(tcplw_path), "stack.go")
    with open(stack_path, "r", encoding="utf-8") as f:
        st_code = f.read()
    existing_profiles = re.findall(r"// \[XRAY-BUILD-PROFILE:([^\]]+)\]", code)
    if existing_profiles and existing_profiles != [profile]:
        raise RuntimeError(
            f"{tcplw_path} was already built as {existing_profiles[0]!r}; "
            f"use a clean v26.12.22 source tree for {profile!r}"
        )
    already_patched = "[XRAY-TCPLW-V5.9.38]" in code
    if not already_patched and "[XRAY-TCPLW-V" in code:
        raise RuntimeError(f"{tcplw_path} 包含旧版 TCP 补丁，请使用干净的上游源码重建")

    growth_original = (
        "\t\t\t} else if !c.recovering {\n"
        "\t\t\t\t// a segment more for every cwnd that arrives\n"
        "\t\t\t\tc.cwnd = min(c.cwnd+max(uint32(uint64(c.mss)*uint64(acked)/uint64(c.cwnd)), 1), uint32(c.window))\n"
        "\t\t\t}"
    )
    if settings["growth_factor"] is None:
        growth_replacement = growth_original
    else:
        growth_replacement = (
            "\t\t\t} else if !c.recovering {\n"
            "\t\t\t\t// a segment more for every cwnd that arrives\n"
            "\t\t\t\tgrow := max(uint32(uint64(c.mss)*uint64(acked)/uint64(c.cwnd)), 1)\n"
            "\t\t\t\tif c.stack.stamps {\n"
            f"\t\t\t\t\t// [WARP-SPEED-PROFILE] {profile} window growth.\n"
            "\t\t\t\t\tgrow = min(acked, max(grow*warpRemoteGrowthFactor, acked/warpRemoteGrowthAckDivisor))\n"
            "\t\t\t\t}\n"
            "\t\t\t\tc.cwnd = min(c.cwnd+grow, uint32(c.window))\n"
            "\t\t\t}"
        )

    soft_loss_original = "\tc.ssthresh = max(min(c.cwnd, c.sndNxt-c.sndUna)/2, 2*uint32(c.mss))"
    if settings["soft_loss_num"] is None:
        soft_loss_replacement = soft_loss_original
    else:
        soft_loss_replacement = (
            soft_loss_original + "\n"
            "\tif c.stack.stamps {\n"
            f"\t\t// [WARP-SPEED-PROFILE] {profile} loss backoff.\n"
            "\t\tc.ssthresh = max(c.cwnd*warpRemoteSoftLossNumerator/warpRemoteSoftLossDenominator, warpRemoteSoftLossFloorMSS*uint32(c.mss))\n"
            "\t}"
        )

    rto_original = (
        "\t\t\t\tssthresh, recovering := c.ssthresh, c.recovering\n"
        "\t\t\t\tc.congested()\n"
        "\t\t\t\tif recovering {\n"
        "\t\t\t\t\tc.ssthresh = ssthresh\n"
        "\t\t\t\t}\n"
        "\t\t\t\tc.cwnd, c.lost = uint32(c.mss), c.sndNxt"
    )
    rto_replacement = rto_original
    if settings["rto_floor_mss"] is not None:
        rto_replacement = (
            "\t\t\t\tssthresh, recovering := c.ssthresh, c.recovering\n"
            "\t\t\t\tprevCwnd := c.cwnd\n"
            "\t\t\t\tc.congested()\n"
            "\t\t\t\tif recovering {\n"
            "\t\t\t\t\tc.ssthresh = ssthresh\n"
            "\t\t\t\t}\n"
            "\t\t\t\tc.cwnd, c.lost = uint32(c.mss), c.sndNxt\n"
            "\t\t\t\tif c.stack.stamps {\n"
            f"\t\t\t\t\t// [WARP-SPEED-PROFILE] {profile} retransmission timeout floor.\n"
            "\t\t\t\t\tc.cwnd = max(warpRemoteRTOFloorMSS*uint32(c.mss), min(c.ssthresh, prevCwnd/4))\n"
            "\t\t\t\t}"
        )

    replacements = [
        # Profile-specific remote TCP policy; local TUN connections keep upstream behavior.
        ("\ttcpWindow = 256 << 10", f"\ttcpWindow = {settings['window']} // [XRAY-TCPLW-V5.9.38] profile={profile}"),
        ("\ttcpLargeWindow = 1 << 20", f"\ttcpLargeWindow = {settings['large_window']} // [XRAY-TCPLW-V5.9.38] profile={profile}"),
        ("\ttcpWindowShift = 5", f"\ttcpWindowShift = {settings['shift']} // [XRAY-TCPLW-V5.9.38] profile={profile}"),
        ("\ttcpHeld = 1024", f"\ttcpHeld = {settings['held']} // [XRAY-TCPLW-V5.9.0] profile={profile}"),
        (
            "\tc.cwnd = tcpStart * uint32(c.mss)",
            "\tc.cwnd = tcpStart * uint32(c.mss)\n"
            "\tif c.stack.stamps {\n"
            f"\t\t// [WARP-SPEED-V5.9.34] Remote profile={profile} startup flight, capped by the peer window.\n"
            "\t\tc.cwnd = min(uint32(c.window), warpRemoteInitialCwndMSS*uint32(c.mss))\n"
            "\t}",
        ),
        (
            "\tif fin || now || c.rcvNxt-c.rcvAcked >= uint32(c.window/4) {",
            "\tackThresh := uint32(c.window / 4)\n"
            "\tif c.stack.stamps {\n"
            f"\t\t// [WARP-SPEED-V5.9.12] Remote profile={profile} ACK threshold.\n"
            "\t\tackThresh = min(ackThresh, warpRemoteAckEveryMSS*uint32(c.mss))\n"
            "\t}\n"
            "\tif fin || now || c.rcvNxt-c.rcvAcked >= ackThresh {",
        ),
        ("\ttcpGiveUpTicks    = 4 * tcpMinuteTicks", f"\ttcpGiveUpTicks    = {settings['give_up_minutes']} * tcpMinuteTicks // [XRAY-TCPLW-PROFILE] {profile}"),
        (
            "\tlostTicks int\n\tlingered  bool\n}",
            "\tlostTicks int\n"
            "\tlingered  bool\n"
            "\tlastRxAt time.Time\n"
            "}",
        ),
        (
            "\t\ttimedAt:         time.Now(),\n\t\tretransmitTicks: tcpRetransmitTicks,\n\t}",
            "\t\ttimedAt:         time.Now(),\n"
            "\t\tretransmitTicks: tcpRetransmitTicks,\n"
            "\t}\n"
            "\tif s.stamps {\n"
            f"\t\t// [XRAY-TCPLW-PROFILE] Remote profile={profile} initial SYN RTO.\n"
            "\t\tc.retransmitTicks = warpRemoteSYNRTOTicks\n"
            "\t}",
        ),
        (growth_original, growth_replacement),
        (
            "\tif !c.recovering && c.sndUna != c.sndNxt && (len(c.sacked) > 0 || !c.sack && c.dupAcks >= 3) {",
            "\tlossSignal := len(c.sacked) > 0 || !c.sack && c.dupAcks >= 3\n"
            "\tif c.stack.stamps {\n"
            "\t\t// [WARP-SPEED-V5.9.38] 大流量允许 >=3 个独立SACK空洞或 >=4*MSS 才减窗，彻底免疫 1~2 包批处理/UDP乱序误杀吞吐\n"
            "\t\tvar sackedBytes uint32\n"
            "\t\tfor _, b := range c.sacked {\n"
            "\t\t\tsackedBytes += b[1] - b[0]\n"
            "\t\t}\n"
            "\t\tif c.sndNxt-c.sndUna < 4*uint32(c.mss) {\n"
            "\t\t\tlossSignal = len(c.sacked) >= 2 || sackedBytes >= 2*uint32(c.mss) || (!c.sack && c.dupAcks >= 3)\n"
            "\t\t} else {\n"
            "\t\t\tlossSignal = (!c.sack && c.dupAcks >= 3) || len(c.sacked) >= 3 || sackedBytes >= 4*uint32(c.mss)\n"
            "\t\t}\n"
            "\t}\n"
            "\tif !c.recovering && c.sndUna != c.sndNxt && lossSignal {",
        ),
        (soft_loss_original, soft_loss_replacement),
        (rto_original, rto_replacement),
        (
            "\tlimit := min(c.sndWnd, uint32(c.window))\n\tenough := limit / 2",
            "\tlimit := min(c.sndWnd, uint32(c.window))\n\tenough := min(limit/4, 16*uint32(c.mss))",
        ),
        (
            "\tsize := len(s.payload) + s.rest",
            "\tsize := len(s.payload) + s.rest\n\tif size > 0 {\n\t\tc.lastRxAt = time.Now()\n\t}",
        ),
        (
            "\tc.sndWnd = window\n\t// the writer goes on when it can write a good part of the window",
            "\tif c.blocked && c.sndUna == c.sndNxt && window > 0 {\n\t\tc.stalled = 0\n\t}\n\tc.sndWnd = window\n\t// the writer goes on when it can write a good part of the window",
        ),
        (
            "\tcase c.blocked:\n"
            "\t\t// the segment that opens the window may have been lost, this one is answered with the window\n"
            "\t\tif c.stalled++; c.stalled%tcpProbeTicks == 0 {\n"
            "\t\t\tc.send(c.sndUna-1, tcpAck, nil, nil)\n"
            "\t\t}\n"
            "\t\tc.arm(tcpTick)",
            "\tcase c.blocked:\n"
            "\t\t// the segment that opens the window may have been lost, this one is answered with the window\n"
            "\t\tif c.stalled++; c.stalled > tcpGiveUpTicks {\n"
            "\t\t\tc.abort(errTCPTimeout)\n"
            "\t\t\treturn\n"
            "\t\t} else if c.stalled%tcpProbeTicks == 0 {\n"
            "\t\t\tc.send(c.sndUna-1, tcpAck, nil, nil)\n"
            "\t\t}\n"
            "\t\tc.arm(tcpTick)",
        ),
        (
            "\tc.sack, c.stamps, c.rcvShift, c.opened = true, s.stamps, tcpWindowShift, opened\n"
            "\ts.conns[f] = c\n"
            "\ts.mu.Unlock()\n"
            "\ts.opening.Add(1)",
            "\tc.sack, c.stamps, c.rcvShift, c.opened = true, s.stamps, tcpWindowShift, opened\n"
            "\ts.conns[f] = c\n"
            "\ts.opening.Add(1)\n"
            "\tregisterWGTCPConn(c)\n"
            "\ts.mu.Unlock()",
        ),
        (
            "\tc.writable.Broadcast()\n\tc.stack.remove(c)",
            "\tc.writable.Broadcast()\n\tunregisterWGTCPConn(c)\n\tc.stack.remove(c)",
        ),
    ]

    applied = 0
    compact_code = re.sub(r"\s+", "", code)
    for idx, (old, new) in enumerate(replacements, 1):
        if already_patched:
            if compact_code.count(re.sub(r"\s+", "", new)) != 1:
                raise RuntimeError(f"[WARP/TCPLW-V5.9.12] {tcplw_path} 第 {idx} 处补丁不完整，请使用干净源码重建")
            continue
        if code.count(old) != 1:
            raise RuntimeError(f"❌ [WARP/TCPLW-V5.9.12] 第 {idx} 处锚点未匹配 ({tcplw_path}): {old.strip()}")
        code = code.replace(old, new, 1)
        applied += 1

    profile_constants = (
        "\n// [XRAY-TCPLW-PROFILE-CONSTANTS]\n"
        "const (\n"
        f'\twarpRemoteBuildProfile = "{profile}"\n'
        f"\twarpRemoteInitialCwndMSS = {settings['initial_cwnd_mss']}\n"
        f"\twarpRemoteAckEveryMSS = {settings['ack_every_mss']}\n"
        f"\twarpRemoteSYNRTOTicks = {settings['syn_rto_ticks']}\n"
        f"\twarpRemoteGrowthFactor = {settings['growth_factor'] or 0}\n"
        f"\twarpRemoteGrowthAckDivisor = {settings['growth_ack_divisor'] or 1}\n"
        f"\twarpRemoteSoftLossNumerator = {settings['soft_loss_num'] or 0}\n"
        f"\twarpRemoteSoftLossDenominator = {settings['soft_loss_den']}\n"
        f"\twarpRemoteSoftLossFloorMSS = {settings['soft_loss_floor_mss']}\n"
        f"\twarpRemoteRTOFloorMSS = {settings['rto_floor_mss'] or 0}\n"
        ")\n"
    )

    wake_helper = """

var (
	wgTCPConnsMu   sync.Mutex
	wgTCPConns     = map[*tcpConn]struct{}{}
	wgTCPWakeOnce  sync.Once
)

func registerWGTCPConn(c *tcpConn) {
	wgTCPWakeOnce.Do(func() {
		go func() {
			lastGen := errors.WGRoamGen.Load()
			ticker := time.NewTicker(120 * time.Millisecond)
			defer ticker.Stop()
			for range ticker.C {
				cur := errors.WGRoamGen.Load()
				if cur != lastGen {
					lastGen = cur
					wakeStalledWGTCPConns()
				}
			}
		}()
	})
	wgTCPConnsMu.Lock()
	wgTCPConns[c] = struct{}{}
	wgTCPConnsMu.Unlock()
}

func unregisterWGTCPConn(c *tcpConn) {
	wgTCPConnsMu.Lock()
	delete(wgTCPConns, c)
	wgTCPConnsMu.Unlock()
}

func wakeStalledWGTCPConns() {
	wgTCPConnsMu.Lock()
	list := make([]*tcpConn, 0, len(wgTCPConns))
	for c := range wgTCPConns {
		list = append(list, c)
	}
	wgTCPConnsMu.Unlock()

	type dlWakeItem struct {
		c      *tcpConn
		rcvNxt uint32
	}
	var dlWake []dlWakeItem

	now := time.Now()
	for _, c := range list {
		c.mu.Lock()
		if c.err == nil && c.sndUna != c.sndNxt && c.retransmits <= 4 {
			// 出站/建连中连接：恢复起步窗口并立刻重传，换口后无需慢爬
			c.stalled = 0
			c.recovering = false
			resetTicks := tcpRetransmitTicks
			if c.stack.stamps {
                resetTicks = max(warpRemoteSYNRTOTicks, c.answerTicks())
			}
			if c.retransmitTicks > resetTicks {
				c.retransmitTicks = resetTicks
			}
			if !c.established {
				c.sendSyn()
				c.timedAt = time.Time{}
			} else {
                minCwnd := uint32(warpRemoteInitialCwndMSS * c.mss)
				if c.cwnd < minCwnd {
					c.cwnd = minCwnd
				}
				// [V5.8.5] 直接重传卡住的首段（修复 V5.8.4 c.resend() 因 lost<=resent 空转且清零 stalled 延后 RTO 的 Bug）
				c.retransmit(c.sndUna, c.sndUna+min(uint32(c.mss), c.sndNxt-c.sndUna))
			}
			c.arm(tcpTick)
		} else if c.err == nil && c.established && c.sndUna == c.sndNxt && !c.closed &&
			(len(c.rcvHeld) > 0 || (!c.lastRxAt.IsZero() && now.Sub(c.lastRxAt) <= 15*time.Second)) {
			// [V5.9.3] 活跃下载流 (15s 内有收包或乱序等待)：发第 1 个 ACK，随后补发 2 个 DupACK 触发远端视频服务器 Fast Retransmit
			c.sendAck()
			dlWake = append(dlWake, dlWakeItem{c: c, rcvNxt: c.rcvNxt})
		}
		c.mu.Unlock()
	}

	if len(dlWake) > 0 {
		go func(items []dlWakeItem) {
			for round := 0; round < 2; round++ {
				time.Sleep(15 * time.Millisecond)
				for _, it := range items {
					it.c.mu.Lock()
					if it.c.err == nil && it.c.established && !it.c.closed && it.c.rcvNxt == it.rcvNxt {
						it.c.sendAck()
					}
					it.c.mu.Unlock()
				}
			}
		}(dlWake)
	}
}
"""
    wake_helper = profile_constants + wake_helper + f"\n{profile_marker}\n"

    if already_patched:
        if compact_code.count(re.sub(r"\s+", "", wake_helper)) != 1:
            raise RuntimeError(f"{tcplw_path} 的 TCP helper 不完整，请使用干净源码重建")
    else:
        code += wake_helper

    old_in = (
        "\tc = newTCPConn(s, f)\n"
        "\tc.synchronize(seg)\n"
        "\ts.mu.Lock()\n"
        "\tif s.closed {\n"
        "\t\ts.mu.Unlock()\n"
        "\t\treturn\n"
        "\t}\n"
        "\ts.conns[f] = c\n"
        "\ts.mu.Unlock()\n"
        "\ts.opening.Add(1)\n"
        "\tc.mu.Lock()\n"
        "\tc.sendSyn()\n"
        "\tc.arm(tcpTick)\n"
        "\tc.mu.Unlock()"
    )
    new_in = (
        "\tc = newTCPConn(s, f)\n"
        "\tc.synchronize(seg)\n"
        "\ts.mu.Lock()\n"
        "\tif s.closed {\n"
        "\t\ts.mu.Unlock()\n"
        "\t\treturn\n"
        "\t}\n"
        "\ts.conns[f] = c\n"
        "\ts.opening.Add(1)\n"
        "\tregisterWGTCPConn(c)\n"
        "\ts.mu.Unlock()\n"
        "\tc.mu.Lock()\n"
        "\tif c.err == nil {\n"
        "\t\tc.sendSyn()\n"
        "\t\tc.arm(tcpTick)\n"
        "\t}\n"
        "\tc.mu.Unlock()"
    )
    if re.sub(r"\s+", "", st_code).count(re.sub(r"\s+", "", new_in)) != 1:
        if st_code.count(old_in) != 1 or "registerWGTCPConn(c)" in st_code:
            raise RuntimeError(f"❌ [WARP/TCPLW-V5.9.10] 未能在 {stack_path} 匹配唯一入站 TCP 接纳锚点")
        st_code = st_code.replace(old_in, new_in, 1)

    speed_test_path = os.path.join(os.path.dirname(tcplw_path), "zz_warp_speed_test.go")
    if os.path.exists(speed_test_path):
        with open(speed_test_path, "r", encoding="utf-8") as f:
            if "[WARP-SPEED-TESTS-V5.9.12]" not in f.read():
                raise RuntimeError(f"{speed_test_path} 已存在非本补丁文件，停止覆盖")

    # The upstream assertion assumes the sender fills a quarter window before
    # the delayed ACK timer fires. Under -race a 16 MiB test flight can take
    # several ticks. Keep the full flight and every upstream assertion intact.
    test_path = os.path.join(os.path.dirname(tcplw_path), "stack_test.go")
    large_test = "func TestTCPLargeSegment(t *testing.T) {"
    timed_test = large_test + """
	// Start the process-wide roaming monitor outside the virtual clock.
	c := new(tcpConn)
	registerWGTCPConn(c)
	unregisterWGTCPConn(c)
	synctest.Test(t, checkTCPLargeSegment)
}

func checkTCPLargeSegment(t *testing.T) {"""
    test_code = checked_rewrite(test_path, [
        ('\t"testing"\n', '\t"testing"\n\t"testing/synctest"\n'),
        (large_test, timed_test),
    ])
    write_text_transaction({tcplw_path: code, stack_path: st_code, test_path: test_code})
    install_go_file("proxy_tun/zz_warp_speed_test.go", speed_test_path)
    print(
        f"  ✔ [WARP/TCPLW-V5.9.68/{profile}] 已升级 {tcplw_path} & {stack_path} "
        f"({applied} 处, remote window={settings['window']}, "
        f"startup={settings['initial_cwnd_mss']} MSS, give-up={settings['give_up_minutes']} min)"
    )
