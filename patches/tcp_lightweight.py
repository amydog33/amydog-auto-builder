import os
import re

from .common import install_go_file, write_text_transaction


def patch_xray_lightweight_tcp_v581():
    tcplw_path = os.path.join("proxy", "tun", "tcp_lightweight.go")
    if not os.path.exists(tcplw_path):
        for root, _, files in os.walk("."):
            if "tcp_lightweight.go" in files:
                tcplw_path = os.path.join(root, "tcp_lightweight.go")
                break
    if not os.path.exists(tcplw_path):
        print("  ⚠ [WARP/TCPLW-V5.9.12] 未找到 tcp_lightweight.go（可能是旧版 gVisor 内核，跳过）")
        return

    with open(tcplw_path, "r", encoding="utf-8") as f:
        code = f.read()

    stack_path = os.path.join(os.path.dirname(tcplw_path), "stack.go")
    with open(stack_path, "r", encoding="utf-8") as f:
        st_code = f.read()
    already_patched = "[XRAY-TCPLW-V5.9.38]" in code
    if not already_patched and "[XRAY-TCPLW-V" in code:
        raise RuntimeError(f"{tcplw_path} 包含旧版 TCP 补丁，请使用干净的上游源码重建")

    replacements = [
        # 远端高 BDP 隧道激进加速：4MB/8MB 窗口 + 48*MSS 起步 + 类 CUBIC 0.75x 柔和退避与加速追窗，本地 TUN 保持上游行为。
        ("\ttcpWindow = 256 << 10", "\ttcpWindow = 4 << 20 // [XRAY-TCPLW-V5.9.38] 256KB -> 4MB"),
        ("\ttcpLargeWindow = 1 << 20", "\ttcpLargeWindow = 8 << 20 // [XRAY-TCPLW-V5.9.38] 1MB -> 8MB"),
        ("\ttcpWindowShift = 5", "\ttcpWindowShift = 7 // [XRAY-TCPLW-V5.9.38] 5 -> 7 (max 8MB)"),
        ("\ttcpHeld = 1024", "\ttcpHeld = 4096 // [XRAY-TCPLW-V5.9.0] 1024 -> 4096"),
        (
            "\tc.cwnd = tcpStart * uint32(c.mss)",
            "\tc.cwnd = tcpStart * uint32(c.mss)\n"
            "\tif c.stack.stamps {\n"
            "\t\t// [WARP-SPEED-V5.9.34] Remote 高 BDP 隧道 48*MSS(~60KB) 高速起步，仍受本地/对端窗口限制。\n"
            "\t\tc.cwnd = min(uint32(c.window), 48*uint32(c.mss))\n"
            "\t}",
        ),
        (
            "\tif fin || now || c.rcvNxt-c.rcvAcked >= uint32(c.window/4) {",
            "\tackThresh := uint32(c.window / 4)\n"
            "\tif c.stack.stamps {\n"
            "\t\t// [WARP-SPEED-V5.9.12] 远端隧道每两个满段确认，避免把接收缓存大小当作 WAN ACK 阈值。\n"
            "\t\tackThresh = min(ackThresh, 2*uint32(c.mss))\n"
            "\t}\n"
            "\tif fin || now || c.rcvNxt-c.rcvAcked >= ackThresh {",
        ),
        # 2) 恢复长连接容忍上限至 120s (保留上游 PR #7156 60s 断网无损续传能力，SYN 建连仍保持快速失败)
        ("\ttcpGiveUpTicks    = 4 * tcpMinuteTicks", "\ttcpGiveUpTicks    = 2 * tcpMinuteTicks // [XRAY-TCPLW-V5.9.0] 240s -> 120s (preserve 60s outage survival)"),
        # 记录最近收包时间，供已有漫游恢复逻辑判断活跃下载。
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
            "\t\t// [XRAY-TCPLW-V5.9.34] 远端高延迟隧道初始 SYN RTO 设为 500ms，兼顾 >350ms 链路不误重传与丢包快恢复\n"
            "\t\tc.retransmitTicks = 5\n"
            "\t}",
        ),
        (
            "\t\t\t} else if !c.recovering {\n"
            "\t\t\t\t// a segment more for every cwnd that arrives\n"
            "\t\t\t\tc.cwnd = min(c.cwnd+max(uint32(uint64(c.mss)*uint64(acked)/uint64(c.cwnd)), 1), uint32(c.window))\n"
            "\t\t\t}",
            "\t\t\t} else if !c.recovering {\n"
            "\t\t\t\t// a segment more for every cwnd that arrives\n"
            "\t\t\t\tgrow := max(uint32(uint64(c.mss)*uint64(acked)/uint64(c.cwnd)), 1)\n"
            "\t\t\t\tif c.stack.stamps {\n"
            "\t\t\t\t\t// [WARP-SPEED-V5.9.34] 高 BDP 隧道类 CUBIC 加速追窗 (4x MSS/RTT + 1/8 acked)，摆脱长延迟慢爬\n"
            "\t\t\t\t\tgrow = min(acked, max(grow*4, acked/8))\n"
            "\t\t\t\t}\n"
            "\t\t\t\tc.cwnd = min(c.cwnd+grow, uint32(c.window))\n"
            "\t\t\t}",
        ),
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
        (
            "\tc.ssthresh = max(min(c.cwnd, c.sndNxt-c.sndUna)/2, 2*uint32(c.mss))",
            "\tc.ssthresh = max(min(c.cwnd, c.sndNxt-c.sndUna)/2, 2*uint32(c.mss))\n"
            "\tif c.stack.stamps {\n"
            "\t\t// [WARP-SPEED-V5.9.34] 远端隧道类 CUBIC 0.75x 柔和退避，避免单次丢包腰斩吞吐\n"
            "\t\tc.ssthresh = max(c.cwnd*3/4, 8*uint32(c.mss))\n"
            "\t}",
        ),
        (
            "\t\t\t\tssthresh, recovering := c.ssthresh, c.recovering\n"
            "\t\t\t\tc.congested()\n"
            "\t\t\t\tif recovering {\n"
            "\t\t\t\t\tc.ssthresh = ssthresh\n"
            "\t\t\t\t}\n"
            "\t\t\t\tc.cwnd, c.lost = uint32(c.mss), c.sndNxt",
            "\t\t\t\tssthresh, recovering := c.ssthresh, c.recovering\n"
            "\t\t\t\tprevCwnd := c.cwnd\n"
            "\t\t\t\tc.congested()\n"
            "\t\t\t\tif recovering {\n"
            "\t\t\t\t\tc.ssthresh = ssthresh\n"
            "\t\t\t\t}\n"
            "\t\t\t\tc.cwnd, c.lost = uint32(c.mss), c.sndNxt\n"
            "\t\t\t\tif c.stack.stamps {\n"
            "\t\t\t\t\t// [WARP-SPEED-V5.9.34] RTO 后保留最低 4*MSS / prevCwnd/4，避免跌回单包龟速恢复\n"
            "\t\t\t\t\tc.cwnd = min(c.ssthresh, max(4*uint32(c.mss), prevCwnd/4))\n"
            "\t\t\t\t}",
        ),
        # 9) 平滑唤醒写协程（避免 4MB 窗口等到空一半 2MB 才唤醒）
        (
            "\tlimit := min(c.sndWnd, uint32(c.window))\n\tenough := limit / 2",
            "\tlimit := min(c.sndWnd, uint32(c.window))\n\tenough := min(limit/4, 16*uint32(c.mss))",
        ),
        (
            "\tsize := len(s.payload) + s.rest",
            "\tsize := len(s.payload) + s.rest\n\tif size > 0 {\n\t\tc.lastRxAt = time.Now()\n\t}",
        ),
        # 14) 零窗口探测 (case c.blocked:) 增加 30s 死连接上限，且收到有效窗口打开 ACK 时清零 stalled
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
        # 注册延后至 DialTCP 与 stack.go 完成初始化并在 s.mu 锁内接纳后执行。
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
				resetTicks = max(5, c.answerTicks())
			}
			if c.retransmitTicks > resetTicks {
				c.retransmitTicks = resetTicks
			}
			if !c.established {
				c.sendSyn()
				c.timedAt = time.Time{}
			} else {
				minCwnd := uint32(48 * c.mss)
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

    # [TCP-PAIR-WRITE-V5.9.10] 两份源码全部验证成功后才写入；异常时恢复已替换文件。
    write_text_transaction({tcplw_path: code, stack_path: st_code})

    # 注入独立单元测试文件，由 Actions 的整个 proxy/tun 包测试执行。
    install_go_file("proxy_tun/zz_warp_speed_test.go", speed_test_path)

    print(
        f"  ✔ [WARP/TCPLW-V5.9.12] 已升级 {tcplw_path} & {stack_path} ({applied} 处: "
        "远端16MSS起步/2MSS确认 + 上游丢包减半与RTO退避 + 锁内注册与漫游恢复)"
    )
