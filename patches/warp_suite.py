import os
import re
import stat
import subprocess

from .common import (
    add_wg_dial_budget,
    fix_wg_dns_context_errors,
    install_go_dir,
    install_go_file,
    normalize_authenticated_rx_hook,
    write_text_transaction,
)


def patch_warp_suite(
    enable_gvisor=True,
    enable_pr7372=True,
    enable_keepalive=True,
    enable_rebind=True,
    enable_junk=True,
    enable_udpbuf=True,
    enable_obfs=True,
):
    import os
    import re
    import stat
    import subprocess
    import urllib.request

    # 8.1 gVisor TCP 内核调优 (InitialCwnd = 32 + Cubic beta=0.80)
    if enable_gvisor:
        r_gv = subprocess.run(
            ["go", "list", "-m", "-f", "{{.Dir}}", "gvisor.dev/gvisor"],
            capture_output=True,
            text=True,
        )
        gvisor_dir = r_gv.stdout.strip() if r_gv.returncode == 0 else ""
        gvisor_tcp_dir = os.path.join(gvisor_dir, "pkg", "tcpip", "transport", "tcp") if gvisor_dir else ""
        if gvisor_tcp_dir and os.path.exists(gvisor_tcp_dir):
            patched_cwnd = 0
            patched_cc = 0
            patched_fc = 0
            patched_west = 0
            patched_hystart = 0
            hystart_files = []
            hystart_syms = set()
            west_syms = set()
            hystart_fn_re = re.compile(
                r"func\s*(?:\([^)]+\)\s*)?[a-zA-Z_]*[hH]y[sS]tart[a-zA-Z0-9_]*\s*\([^)]*\)\s*(?:(bool)\s*)?\{"
            )

            def _bypass_hystart_fn(m):
                ret_type = (m.group(1) or "").strip()
                ret_stmt = "return false" if ret_type == "bool" else "return"
                return m.group(0) + f"\n\tif true {{\n\t\t{ret_stmt} // [WG-CUBIC-HYBLA-V5.9.66]\n\t}}"

            for fname in os.listdir(gvisor_tcp_dir):
                if not fname.endswith(".go") or fname.endswith("_test.go"):
                    continue
                fpath = os.path.join(gvisor_tcp_dir, fname)
                try:
                    os.chmod(fpath, stat.S_IWRITE | stat.S_IREAD)
                except Exception:
                    pass
                with open(fpath, "r", encoding="utf-8") as f:
                    tc_code = f.read()
                orig_tc = tc_code

                tc_code, n1 = re.subn(r"\bInitialCwnd\s*=\s*\d+\b", "InitialCwnd = 64", tc_code)
                patched_cwnd += n1

                # 借鉴 sing-box / gVisor LFN: 扩充默认收发窗口与上限，匹配 236~378ms 高 BDP 链路吞吐
                tc_code, n_rbuf = re.subn(r"\bDefaultReceiveBufferSize\s*=\s*1\s*<<\s*20\b", "DefaultReceiveBufferSize = 8 << 20", tc_code)
                tc_code, n_sbuf = re.subn(r"\bDefaultSendBufferSize\s*=\s*1\s*<<\s*20\b", "DefaultSendBufferSize = 6 << 20", tc_code)
                tc_code, n_mbuf = re.subn(r"\bMaxBufferSize\s*=\s*4\s*<<\s*20\b", "MaxBufferSize = 32 << 20", tc_code)
                patched_cc += n_rbuf + n_sbuf + n_mbuf

                # [WG-CUBIC-HYBLA-V5.9.66] 若上游 gVisor 启用 HyStart，避免批处理抖动链路误判拥塞提前退出慢启动
                if re.search(r"hystart", tc_code, flags=re.I):
                    hystart_files.append(fname)
                    if fname in ("cubic.go", "snd.go"):
                        hystart_syms.update(re.findall(r"\b[a-zA-Z_]*[hH]y[sS]tart[a-zA-Z0-9_]*\b", tc_code))
                    tc_code, n_hs = re.subn(
                        r"(\b[hH]y[sS]tart(?:Enabled|Enable)\s*(?::=|=|:)\s*)true\b",
                        r"\g<1>false",
                        tc_code,
                    )
                    patched_hystart += n_hs
                    if fname in ("cubic.go", "snd.go") and "[WG-CUBIC-HYBLA-V5.9.66]" not in tc_code:
                        tc_code, n_hs_fn = hystart_fn_re.subn(_bypass_hystart_fn, tc_code)
                        patched_hystart += n_hs_fn

                if fname == "cubic.go":
                    tc_code, n2 = re.subn(r"(\b[bB]eta\s*[:=]\s*)0\.\d+\b", r"\g<1>0.85", tc_code)
                    # Hybla 思路：将 C 从 0.4 提升至 0.80，缩短高延迟节点恢复时间 K
                    tc_code, n3 = re.subn(r"(\b[cC]\s*[:=]\s*)0\.4\d*\b", r"\g<1>0.80", tc_code)
                    # 防止抖动丢包触发 fast convergence 过度压低 WMax（默认 (1+beta)/2）
                    tc_code, n_fc = re.subn(
                        r"\*\s*\(\s*1(?:\.0)?\s*\+\s*(?:[a-zA-Z_][\w.]*\.)?[bB]eta\s*\)\s*/\s*2(?:\.0)?",
                        "* 0.96",
                        tc_code,
                    )
                    # 补偿 Beta=0.85 后 RFC 9438 WEst 线性斜率 3*(1-beta)/(1+beta) 减半问题（3.0 -> 7.5 恢复并适度提速爬坡）
                    tc_code, n_west = re.subn(
                        r"\b3(?:\.0)?(\s*\*\s*\(\s*1(?:\.0)?\s*-\s*(?:[a-zA-Z_][\w.]*\.)?[bB]eta\s*\)\s*\)?\s*/\s*\(\s*1(?:\.0)?\s*\+\s*(?:[a-zA-Z_][\w.]*\.)?[bB]eta\s*\))",
                        r"7.5\1",
                        tc_code,
                    )
                    if n_west == 0:
                        west_syms.update(re.findall(r"\b(?:WEst|wEst|[a-zA-Z_]*[rR]eno[a-zA-Z0-9_]*)\b", tc_code))
                    patched_cc += n2 + n3
                    patched_fc += n_fc
                    patched_west += n_west

                if tc_code != orig_tc:
                    with open(fpath, "w", encoding="utf-8", newline="\n") as f:
                        f.write(tc_code)
            hs_syms_str = f"[{','.join(sorted(hystart_syms)[:6])}]" if hystart_syms else ""
            west_syms_str = f"[{','.join(sorted(west_syms)[:6])}]" if patched_west == 0 and west_syms else ""
            hs_note = f"HyStart={patched_hystart}处({','.join(sorted(hystart_files)) or '无'}{hs_syms_str})"
            print(
                f"  ✔ [WARP/gVisor-V5.9.66] InitialCwnd=64 ({patched_cwnd}处)，"
                f"Cubic Beta=0.85+C=0.80+8M/6M/32M窗 ({patched_cc}处)，"
                f"FastConv=0.96 ({patched_fc}处)，WEst斜率补偿=7.5 ({patched_west}处{west_syms_str})，{hs_note}"
            )
        else:
            print("  ⚠ [WARP/gVisor] 未找到 gVisor 源码目录，跳过 TCP 调优")

    # 8.2 合入上游 PR #7372 (Fix noise after udphop，固定补丁 SHA256 校验，失败默认中止构建)
    if enable_pr7372 and os.path.exists("transport/internet/finalmask/udphop"):
        import hashlib
        import time

        pr_file = "_pr7372_noise_udphop.patch"
        expected_sha256 = os.environ.get(
            "PR7372_PATCH_SHA256",
            "fdbde49d28f1339b037ed570e306f850804d0485091bb49130275e16497f7be0",
        ).strip().lower()
        allow_skip = os.environ.get("ALLOW_PR7372_SKIP", "").strip() == "1"
        gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
        sources = [
            (
                "https://api.github.com/repos/XTLS/Xray-core/pulls/7372",
                {
                    "User-Agent": "xray-patch/1.0",
                    "Accept": "application/vnd.github.v3.patch",
                    **({"Authorization": f"Bearer {gh_token}"} if gh_token else {}),
                },
            ),
            (
                "https://github.com/XTLS/Xray-core/pull/7372.patch",
                {"User-Agent": "xray-patch/1.0"},
            ),
        ]

        patch_bytes = b""
        last_err = ""
        for attempt in range(1, 4):
            for url, headers in sources:
                try:
                    req = urllib.request.Request(url, headers=headers)
                    with urllib.request.urlopen(req, timeout=20) as resp:
                        data = resp.read()
                    if data and b"diff --git" in data:
                        got_sha = hashlib.sha256(data).hexdigest().lower()
                        if expected_sha256 and got_sha != expected_sha256:
                            raise RuntimeError(
                                f"PR #7372 补丁 SHA256 不匹配: got={got_sha} expected={expected_sha256}"
                            )
                        patch_bytes = data
                        break
                except Exception as e:
                    last_err = f"{url} -> {e}"
            if patch_bytes:
                break
            time.sleep(attempt * 3)

        if not patch_bytes:
            if allow_skip:
                print(f"  ⚠ [WARP/Finalmask] ALLOW_PR7372_SKIP=1 已开启，跳过 PR #7372: {last_err}")
            else:
                raise RuntimeError(f"❌ [WARP/Finalmask] 获取/校验固定 PR #7372 补丁失败，中止构建: {last_err}")
        else:
            with open(pr_file, "wb") as pf:
                pf.write(patch_bytes)
            try:
                rev = subprocess.run(
                    ["git", "apply", "--reverse", "--check", "--ignore-whitespace", pr_file],
                    capture_output=True,
                    text=True,
                )
                if rev.returncode == 0:
                    print("  ✔ [WARP/Finalmask] PR #7372 已合入 (幂等跳过)")
                else:
                    chk = subprocess.run(
                        ["git", "apply", "--check", "--ignore-whitespace", pr_file],
                        capture_output=True,
                        text=True,
                    )
                    cmd = (
                        ["git", "apply", "--ignore-whitespace", pr_file]
                        if chk.returncode == 0
                        else ["git", "apply", "--3way", "--ignore-whitespace", pr_file]
                    )
                    res = subprocess.run(cmd, capture_output=True, text=True)
                    if res.returncode != 0:
                        raise RuntimeError(f"❌ 应用 PR #7372 补丁失败:\n{res.stderr.strip()}")
                    print(f"  ✔ [WARP/Finalmask] PR #7372 补丁合入成功 (sha256={expected_sha256[:12]})")
            finally:
                if os.path.exists(pr_file):
                    os.remove(pr_file)
    wg_dir = "proxy/wireguard"
    if not os.path.exists(wg_dir):
        return

    # 8.3 原生 WireGuard 节点默认注入 25s KeepAlive (降低闲置 32B 小包密度，同时稳住宽带 NAT 映射)
    if enable_keepalive:
        patched_ka = False
        ka_pattern = re.compile(
            r'([ \t]*)if\s+([a-zA-Z0-9_.]+)\.KeepAlive\s*!=\s*""\s*\{[ \t]*\r?\n'
            r'([ \t]*)([a-zA-Z0-9_.]+)\.WriteString\("persistent_keepalive_interval="\s*\+\s*\2\.KeepAlive\s*\+\s*"\\n"\)[ \t]*\r?\n'
            r'\1\}'
        )
        ka_repl = (
            r'\1if \2.KeepAlive != "" {\n'
            r'\3\4.WriteString("persistent_keepalive_interval=" + \2.KeepAlive + "\\n") // [WG-KEEPALIVE-V5.9.9] 尊重显式 "0"\n'
            r'\1} else {\n'
            r'\3\4.WriteString("persistent_keepalive_interval=34\\n") // [WG-KEEPALIVE-V5.9.9]\n'
            r'\1}'
        )
        for fname in os.listdir(wg_dir):
            if not fname.endswith(".go"):
                continue
            fpath = os.path.join(wg_dir, fname)
            with open(fpath, "r", encoding="utf-8") as f:
                wg_code = f.read()
            if "[WG-KEEPALIVE-V5.9.9]" in wg_code:
                patched_ka = True
                print(f"  ✔ [WARP/KeepAlive] {fpath} 已包含补丁 (幂等跳过)")
                continue
            new_code, n_ka = ka_pattern.subn(ka_repl, wg_code)
            if n_ka > 0:
                with open(fpath, "w", encoding="utf-8", newline="\n") as f:
                    f.write(new_code)
                patched_ka = True
                print(f"  ✔ [WARP/KeepAlive] 已在 {fpath} 注入默认 34s KeepAlive")
        if not patched_ka:
            print("  ⚠ [WARP/KeepAlive] 未匹配到 KeepAlive 拼接逻辑，请检查 proxy/wireguard 源码")

    # 8.4 统一 WireGuard bind.go 增强套件 ([WG-BIND-SUITE-V5.9.6-NoLoopHeal])
    #     配置：BoringTun 认证下行真实缺包率联动 + 退避到期自动唤醒(消25s空窗) + 取消Type4自断
    #          + 并发小包保护(16突发/35pps，仅大流量退让) + 仅真闲置>=8s平滑换口
    #          + 250ms快速影子救活(正常Rekey零扇出) + QUIC Initial+Short伪装 + 34~39s安全KeepAlive
    if any((enable_rebind, enable_junk, enable_udpbuf, enable_obfs)):
        bind_path = os.path.join(wg_dir, "bind.go")
        if os.path.exists(bind_path):
            with open(bind_path, "r", encoding="utf-8") as f:
                bind_code = f.read()

            if "[WG-BIND-SUITE-V5.9.37]" in bind_code:
                print(f"  ✔ [WARP/BindSuite] {bind_path} 已包含 V5.9.37 零重复包防重放+RFC8305极速DNS+WAN乱序防误降窗 (幂等跳过)")
            else:
                if any(m in bind_code for m in ("[WG-REBIND]", "[WG-JUNK]", "tuneWGUDPBuf", "[WG-OBFS]", "[WG-BIND-SUITE")):
                    raise RuntimeError(
                        f"❌ {bind_path} 含有旧版补丁，请使用干净的上游源码构建"
                    )

                for imp in [
                    '\t"crypto/aes"',
                    '\t"crypto/cipher"',
                    '\t"crypto/hmac"',
                    '\tcrand "crypto/rand"',
                    '\t"crypto/sha256"',
                    '\t"encoding/binary"',
                    '\tmrand "math/rand/v2"',
                    '\t"sync/atomic"',
                    '\t"net/netip"',
                    '\t"strconv"',
                    '\t"time"',
                    '\twgdevice "golang.zx2c4.com/wireguard/device"',
                ]:
                    pkg = imp.split('"')[1]
                    if f'"{pkg}"' not in bind_code:
                        bind_code = bind_code.replace("import (\n", "import (\n" + imp + "\n", 1)

                replacements = [
                    (
                        "\tnet.PacketConn\n\tcloseCh chan struct{}\n\tmu      sync.Mutex\n}",
                        "\tnet.PacketConn\n"
                        "\tcloseCh            chan struct{}\n"
                        "\tmu                 sync.Mutex\n"
                        "\thealDevice         *wgdevice.Device\n"
                        "\tewmaHealth         ewmaHealthTracker\n"
                        "\tconnRef            atomic.Pointer[wgConnRef]\n"
                        "\thasFinalMask       bool\n"
                        "\tnextNoiseAtNano    atomic.Int64\n"
                        "\thsStreak           int\n"
                        "\thsGen              uint64\n"
                        "\thsAckedGen         uint64\n"
                        "\thsStartAt          time.Time\n"
                        "\thsAttemptAt        time.Time\n"
                        "\thsWaveRetried      bool\n"
                        "\thsFromDataHeal     bool\n"
                        "\thsAfterRebind      bool\n"
                        "\tportFresh          bool\n"
                        "\trebinding          bool\n"
                        "\trebindAfterBackoff bool\n"
                        "\tlastRebind         time.Time\n"
                        "\tbackoffUntil       time.Time\n"
                        "\tbackoffStage       int\n"
                        "\tlastRxAt           time.Time\n"
                        "\tlastPayloadRxAt    time.Time\n"
                        "\tpayloadRxSinceReb  int\n"
                        "\tfirstUnackedAt     time.Time\n"
                        "\tlastTxDataAt       time.Time\n"
                        "\ttxUnacked          int\n"
                        "\tlastHealAt         time.Time\n"
                        "\thealFalseStreak    int\n"
                        "\ttrickleWinStart    time.Time\n"
                        "\ttrickleTx          int\n"
                        "\ttrickleRx          int\n"
                        "\tlastTrickleHealAt  time.Time\n"
                        "\ttrickleStreak      int\n"
                        "\ttrickleBadHits     int\n"
                        "\ttrickleHealAt      time.Time\n"
                        "\tlastNoiseAt        time.Time\n"
                        "\tnextNoiseDelay     time.Duration\n"
                        "\tdupCh              chan wgDupItem\n"
                        "\tdupTokens          float64\n"
                        "\tdupLast            time.Time\n"
                        "\tshadowType2Ch      chan wgShadowReply\n"
                        "\tportRotateAt       time.Time\n"
                        "\tdupBurstWinStart   time.Time\n"
                        "\tdupBurstPkts       int\n"
                        "\tdupBulkUntil       time.Time\n"
                        "\tdupBurstWinNano    atomic.Int64\n"
                        "\tdupBurstPktsA      atomic.Int32\n"
                        "\tdupBulkUntilNano   atomic.Int64\n"
                        "\tcachedTxAddr       atomic.Pointer[wgCachedAddr]\n"
                        "\tcachedRxEP         atomic.Pointer[wgCachedRxEP]\n"
                        "}",
                    ),
                    (
                        '''\tb.PacketConn = c
\tch := make(chan struct{})
\tb.closeCh = ch

\treturn []conn.ReceiveFunc{
\t\tfunc(bufs [][]byte, sizes []int, eps []conn.Endpoint) (n int, err error) {
\t\t\tfor {
\t\t\t\tn, addr, err := c.ReadFrom(bufs[0])
\t\t\t\tif err != nil {
\t\t\t\t\tif goerrors.Is(err, io.EOF) || goerrors.Is(err, io.ErrClosedPipe) || goerrors.Is(err, net.ErrClosed) {
\t\t\t\t\t\tselect {
\t\t\t\t\t\tcase <-ch:
\t\t\t\t\t\tdefault:
\t\t\t\t\t\t\terrors.LogErrorInner(context.Background(), err, "unexpected closed")
\t\t\t\t\t\t\tif b.downFunc != nil {
\t\t\t\t\t\t\t\tgo func() {
\t\t\t\t\t\t\t\t\tcommon.Must(b.downFunc())
\t\t\t\t\t\t\t\t}()
\t\t\t\t\t\t\t}
\t\t\t\t\t\t}
\t\t\t\t\t\treturn 0, net.ErrClosed
\t\t\t\t\t}
\t\t\t\t\terrors.LogErrorInner(context.Background(), err, "bind recv err")
\t\t\t\t\tcontinue
\t\t\t\t}
\t\t\t\tif n > 3 {''',
                        '''\ttuneWGUDPBuf(c)
\tb.PacketConn = c
\tch := make(chan struct{})
\tb.closeCh = ch
\tb.hsStreak = 0
\tb.hsGen = 0
\tb.hsAckedGen = 0
\tb.hsStartAt = time.Time{}
\tb.hsAttemptAt = time.Time{}
\tb.hsWaveRetried = false
\tb.hsFromDataHeal = false
\tb.hsAfterRebind = false
\tb.portFresh = true
\tb.rebinding = false
\tb.rebindAfterBackoff = false
\tb.lastRebind = time.Time{}
\tb.backoffUntil = time.Time{}
\tb.backoffStage = 0
\tb.lastRxAt = time.Time{}
\tb.lastPayloadRxAt = time.Time{}
\tb.payloadRxSinceReb = 0
\tb.firstUnackedAt = time.Time{}
\tb.lastTxDataAt = time.Time{}
\tb.txUnacked = 0
\tb.lastHealAt = time.Time{}
\tb.healFalseStreak = 0
\tb.trickleWinStart = time.Time{}
\tb.trickleTx = 0
\tb.trickleRx = 0
\tb.lastTrickleHealAt = time.Time{}
\tb.trickleStreak = 0
\tb.trickleBadHits = 0
\tb.trickleHealAt = time.Time{}
\tb.lastNoiseAt = time.Time{}
\tb.nextNoiseDelay = 0
\tdupCh := make(chan wgDupItem, 64)
\tb.dupCh = dupCh
\tb.dupTokens = wgDupSmallBurst
\tb.dupLast = time.Time{}
\tb.dupBurstWinStart = time.Time{}
\tb.dupBurstPkts = 0
\tb.dupBulkUntil = time.Time{}
\tb.dupBurstWinNano.Store(0)
\tb.dupBurstPktsA.Store(0)
\tb.dupBulkUntilNano.Store(0)
\tb.connRef.Store(&wgConnRef{pc: c, chained: isWGChainedConn(c), finalMask: b.hasFinalMask})
\tb.nextNoiseAtNano.Store(0)
\tb.portRotateAt = time.Now().Add(time.Duration(720+mrand.IntN(241)) * time.Second)
\tshadowCh := make(chan wgShadowReply, 4)
\tb.shadowType2Ch = shadowCh
\tgo b.wgDupWorker(dupCh, ch)
\tstartWGRouteWatcher(ch, b.onOSRouteChanged)

\treturn []conn.ReceiveFunc{
\t\tfunc(bufs [][]byte, sizes []int, eps []conn.Endpoint) (n int, err error) {
\t\t\tif len(bufs) == 0 {
\t\t\t\treturn 0, nil
\t\t\t}
\t\t\tfor {
\t\t\t\tselect {
\t\t\t\tcase <-ch:
\t\t\t\t\treturn 0, net.ErrClosed
\t\t\t\tdefault:
\t\t\t\t}
\t\t\t\t// [WG-BIND-V5.9.14] 批处理排空影子端口赢得的 Type 2 回包，降低唤醒次数
\t\t\t\tbatchN := 0
\t\t\t\tdrainDone := false
\t\t\t\tfor batchN < len(bufs) && !drainDone {
\t\t\t\t\tselect {
\t\t\t\t\tcase rep := <-shadowCh:
\t\t\t\t\t\tcopied := copy(bufs[batchN], rep.data)
\t\t\t\t\t\tif copied > 3 {
\t\t\t\t\t\t\tbufs[batchN][1] = 0
\t\t\t\t\t\t\tbufs[batchN][2] = 0
\t\t\t\t\t\t\tbufs[batchN][3] = 0
\t\t\t\t\t\t}
\t\t\t\t\t\tif ep := b.getCachedRxEndpoint(rep.addr); ep != nil {
\t\t\t\t\t\t\tsizes[batchN] = copied
\t\t\t\t\t\t\teps[batchN] = ep
\t\t\t\t\t\t\tbatchN++
\t\t\t\t\t\t}
\t\t\t\t\tdefault:
\t\t\t\t\t\tdrainDone = true
\t\t\t\t\t}
\t\t\t\t}
\t\t\t\tif batchN > 0 {
\t\t\t\t\treturn batchN, nil
\t\t\t\t}

\t\t\t\tvar cur net.PacketConn
\t\t\t\tif ref := b.connRef.Load(); ref != nil && ref.pc != nil {
\t\t\t\t\tcur = ref.pc
\t\t\t\t} else {
\t\t\t\t\tb.mu.Lock()
\t\t\t\t\tcur = b.PacketConn
\t\t\t\t\tb.mu.Unlock()
\t\t\t\t}
\t\t\t\tif cur == nil {
\t\t\t\t\treturn 0, net.ErrClosed
\t\t\t\t}
\t\t\t\tvar apBuf [64]netip.AddrPort
\t\t\t\taps := apBuf[:]
\t\t\t\tif len(bufs) > len(apBuf) {
\t\t\t\t\taps = make([]netip.AddrPort, len(bufs))
\t\t\t\t}
\t\t\t\tvar n0 int
\t\t\t\tvar addr0 net.Addr
\t\t\t\tvar err error
\t\t\t\tuc, isUDP := cur.(*net.UDPConn)
\t\t\t\tvar rxStats interface{ AddReadBytes(int64) }
\t\t\t\tif !isUDP {
\t\t\t\t\tif uw, ok := cur.(interface{ UnwrapUDPConn() *net.UDPConn }); ok {
\t\t\t\t\t\tif inner := uw.UnwrapUDPConn(); inner != nil {
\t\t\t\t\t\t\tuc = inner
\t\t\t\t\t\t\tisUDP = true
\t\t\t\t\t\t\tif rc, rok := cur.(interface{ AddReadBytes(int64) }); rok {
\t\t\t\t\t\t\t\trxStats = rc
\t\t\t\t\t\t\t}
\t\t\t\t\t\t}
\t\t\t\t\t}
\t\t\t\t}
\t\t\t\tif isUDP {
\t\t\t\t\tn0, aps[0], err = uc.ReadFromUDPAddrPort(bufs[0])
\t\t\t\t} else {
\t\t\t\t\tn0, addr0, err = cur.ReadFrom(bufs[0])
\t\t\t\t}
\t\t\t\tif err != nil {
\t\t\t\t\tb.mu.Lock()
\t\t\t\t\tswapped := b.PacketConn != nil && b.PacketConn != cur
\t\t\t\t\tb.mu.Unlock()
\t\t\t\t\tif swapped {
\t\t\t\t\t\tcontinue
\t\t\t\t\t}
\t\t\t\t\tif goerrors.Is(err, io.EOF) || goerrors.Is(err, io.ErrClosedPipe) || goerrors.Is(err, net.ErrClosed) {
\t\t\t\t\t\tselect {
\t\t\t\t\t\tcase <-ch:
\t\t\t\t\t\tdefault:
\t\t\t\t\t\t\terrors.LogErrorInner(context.Background(), err, "unexpected closed")
\t\t\t\t\t\t\tif b.downFunc != nil {
\t\t\t\t\t\t\t\tgo func() {
\t\t\t\t\t\t\t\t\tcommon.Must(b.downFunc())
\t\t\t\t\t\t\t\t}()
\t\t\t\t\t\t\t}
\t\t\t\t\t\t}
\t\t\t\t\t\treturn 0, net.ErrClosed
\t\t\t\t\t}
\t\t\t\t\terrors.LogErrorInner(context.Background(), err, "bind recv err")
\t\t\t\t\tcontinue
\t\t\t\t}

\t\t\t\tbatchN = 1
\t\t\t\tsizes[0] = n0
\t\t\t\tif isUDP {
\t\t\t\t\tvar rxBytes int64
\t\t\t\t\tif n0 > 0 {
\t\t\t\t\t\trxBytes = int64(n0)
\t\t\t\t\t}
\t\t\t\t\tep0 := b.getCachedRxEndpointAP(aps[0])
\t\t\t\t\tif ep0 == nil {
\t\t\t\t\t\tif rxStats != nil && rxBytes > 0 {
\t\t\t\t\t\t\trxStats.AddReadBytes(rxBytes)
\t\t\t\t\t\t}
\t\t\t\t\t\tcontinue
\t\t\t\t\t}
\t\t\t\t\teps[0] = ep0
\t\t\t\t\tif len(bufs) > 1 {
\t\t\t\t\t\tdrained := wgDrainUDPBatch(uc, bufs, sizes, aps, 1)
\t\t\t\t\t\tif rxStats != nil {
\t\t\t\t\t\t\tfor i := 1; i < drained; i++ {
\t\t\t\t\t\t\t\tif sizes[i] > 0 {
\t\t\t\t\t\t\t\t\trxBytes += int64(sizes[i])
\t\t\t\t\t\t\t\t}
\t\t\t\t\t\t\t}
\t\t\t\t\t\t}
\t\t\t\t\t\tvalidN := 1
\t\t\t\t\t\tfor i := 1; i < drained; i++ {
\t\t\t\t\t\t\tep := b.getCachedRxEndpointAP(aps[i])
\t\t\t\t\t\t\tif ep == nil {
\t\t\t\t\t\t\t\tcontinue
\t\t\t\t\t\t\t}
\t\t\t\t\t\t\tif validN != i {
\t\t\t\t\t\t\t\tcopy(bufs[validN], bufs[i][:sizes[i]])
\t\t\t\t\t\t\t\tsizes[validN] = sizes[i]
\t\t\t\t\t\t\t}
\t\t\t\t\t\t\tif sizes[validN] > 3 {
\t\t\t\t\t\t\t\tbufs[validN][1] = 0
\t\t\t\t\t\t\t\tbufs[validN][2] = 0
\t\t\t\t\t\t\t\tbufs[validN][3] = 0
\t\t\t\t\t\t\t}
\t\t\t\t\t\t\teps[validN] = ep
\t\t\t\t\t\t\tvalidN++
\t\t\t\t\t\t}
\t\t\t\t\t\tbatchN = validN
\t\t\t\t\t}
\t\t\t\t\tif rxStats != nil && rxBytes > 0 {
\t\t\t\t\t\trxStats.AddReadBytes(rxBytes)
\t\t\t\t\t}
\t\t\t\t} else {
\t\t\t\t\tep0 := b.getCachedRxEndpoint(addr0)
\t\t\t\t\tif ep0 == nil {
\t\t\t\t\t\tcontinue
\t\t\t\t\t}
\t\t\t\t\teps[0] = ep0
\t\t\t\t}

\t\t\t\tref := b.connRef.Load()
\t\t\t\tif ref != nil && ref.pc != cur {
\t\t\t\t\t// 原子防裂脑：影子端口已接管，直接无锁丢弃旧端口迟到批次
\t\t\t\t\tcontinue
\t\t\t\t}
\t\t\t\tif ref == nil || !ref.chained {
\t\t\t\t\thasType2 := false
\t\t\t\t\thasPayloadData := false
\t\t\t\t\tpayloadCount := 0
\t\t\t\t\tfor i := 0; i < batchN; i++ {
\t\t\t\t\t\tsz := sizes[i]
\t\t\t\t\t\tif sz == 92 && bufs[i][0] == 2 {
\t\t\t\t\t\t\thasType2 = true
\t\t\t\t\t\t} else if sz > 32 && bufs[i][0] == 4 {
\t\t\t\t\t\t\thasPayloadData = true
\t\t\t\t\t\t\tpayloadCount++
\t\t\t\t\t\t}
\t\t\t\t\t}
\t\t\t\t\tnowRx := time.Now()
\t\t\t\t\tb.mu.Lock()
\t\t\t\t\tif b.PacketConn != cur {
\t\t\t\t\t\tb.mu.Unlock()
\t\t\t\t\t\tcontinue
\t\t\t\t\t}
\t\t\t\t\tb.lastRxAt = nowRx
\t\t\t\t\tif hasType2 || hasPayloadData {
\t\t\t\t\t\t// [V5.6] 仅有效载荷 Type4 (>32B) 或 Type2 清零 txUnacked；32B 空 KeepAlive 不掩盖业务黑洞
\t\t\t\t\t\tb.txUnacked = 0
\t\t\t\t\t\tb.firstUnackedAt = time.Time{}
\t\t\t\t\t}
\t\t\t\t\tif payloadCount > 0 {
\t\t\t\t\t\tb.lastPayloadRxAt = nowRx
\t\t\t\t\t\tb.trickleRx += payloadCount
\t\t\t\t\t\tb.payloadRxSinceReb += payloadCount
\t\t\t\t\t\tif b.payloadRxSinceReb >= 3 {
\t\t\t\t\t\t\tb.backoffStage = 0
\t\t\t\t\t\t}
\t\t\t\t\t}
\t\t\t\t\tlogPrimaryWin := false
\t\t\t\t\tnotifyRoamWin := false
\t\t\t\t\tvar hsElapsed time.Duration
\t\t\t\t\tif hasType2 {
\t\t\t\t\t\tif b.hsAckedGen < b.hsGen {
\t\t\t\t\t\t\tif !b.hsAttemptAt.IsZero() {
\t\t\t\t\t\t\t\thsElapsed = nowRx.Sub(b.hsAttemptAt).Round(time.Millisecond)
\t\t\t\t\t\t\t} else if !b.hsStartAt.IsZero() {
\t\t\t\t\t\t\t\thsElapsed = nowRx.Sub(b.hsStartAt).Round(time.Millisecond)
\t\t\t\t\t\t\t}
\t\t\t\t\t\t\tif b.hsAfterRebind {
\t\t\t\t\t\t\t\tnotifyRoamWin = true
\t\t\t\t\t\t\t}
\t\t\t\t\t\t\tif b.hsFromDataHeal {
\t\t\t\t\t\t\t\t// 主端口正常回包说明并非端口死亡，退避下次 DATA-HEAL 防死循环
\t\t\t\t\t\t\t\tb.healFalseStreak++
\t\t\t\t\t\t\t\tlogPrimaryWin = true
\t\t\t\t\t\t\t} else if b.hsAfterRebind || b.hsStreak >= 2 {
\t\t\t\t\t\t\t\tif b.hsStreak >= 2 {
\t\t\t\t\t\t\t\t\tb.healFalseStreak = 0
\t\t\t\t\t\t\t\t}
\t\t\t\t\t\t\t\tlogPrimaryWin = true
\t\t\t\t\t\t\t}
\t\t\t\t\t\t}
\t\t\t\t\t\tb.hsStreak = 0
\t\t\t\t\t\tb.hsStartAt = time.Time{}
\t\t\t\t\t\tb.hsAttemptAt = time.Time{}
\t\t\t\t\t\tb.hsWaveRetried = false
\t\t\t\t\t\tb.backoffStage = 0
\t\t\t\t\t\tb.backoffUntil = time.Time{}
\t\t\t\t\t\tb.rebindAfterBackoff = false
\t\t\t\t\t\tb.hsAckedGen = b.hsGen
\t\t\t\t\t\tb.hsFromDataHeal = false
\t\t\t\t\t\tb.hsAfterRebind = false
\t\t\t\t\t\tb.lastTxDataAt = time.Time{}
\t\t\t\t\t\tb.trickleWinStart = time.Time{}
\t\t\t\t\t\tb.trickleTx = 0
\t\t\t\t\t\tb.trickleRx = 0
\t\t\t\t\t\tb.trickleBadHits = 0
\t\t\t\t\t\tb.trickleHealAt = time.Time{}
\t\t\t\t\t}
\t\t\t\t\tb.mu.Unlock()
\t\t\t\t\tif hsElapsed > 0 {
\t\t\t\t\t\tb.ewmaHealth.RecordSuccess(hsElapsed)
\t\t\t\t\t}
\t\t\t\t\tif notifyRoamWin {
\t\t\t\t\t\terrors.WGRoamGen.Add(1)
\t\t\t\t\t}
\t\t\t\t\tif logPrimaryWin {
\t\t\t\t\t\terrors.LogWarning(context.Background(), "[WG-HS-OK] primary UDP port won Type2 in ", hsElapsed)
\t\t\t\t\t}
\t\t\t\t}
\t\t\t\tn = sizes[0]
\t\t\t\tif n > 3 {''',
                    ),
                    (
                        '''\t\t\t\tsizes[0] = n
\t\t\t\teps[0] = &conn.StdNetEndpoint{AddrPort: addr.(*net.UDPAddr).AddrPort()}
\t\t\t\treturn 1, nil''',
                        '''\t\t\t\treturn batchN, nil''',
                    ),
                    (
                        '''func (b *bind) BatchSize() int {
\treturn 1
}''',
                        '''func (b *bind) BatchSize() int {
\treturn 64 // [WG-BATCH-V5.9.31] 开启 64 包批处理，匹配 wireguard-go 加密/发送流水线
}''',
                    ),
                    (
                        '''func (b *bind) Send(bufs [][]byte, ep conn.Endpoint) (err error) {
\tb.mu.Lock()
\tc := b.PacketConn
\tb.mu.Unlock()

\tif c == nil {''',
                        '''func (b *bind) Send(bufs [][]byte, ep conn.Endpoint) (err error) {
\t// [WG-BIND-SUITE-V5.9.37]
\tisHandshake := false
\tisData := false
\tpayloadPkts := 0
\tfor _, pktBuf := range bufs {
\t\tif len(pktBuf) == 148 && pktBuf[0] == 1 {
\t\t\tisHandshake = true
\t\t} else if len(pktBuf) >= 32 && pktBuf[0] == 4 {
\t\t\tisData = true
\t\t\tif len(pktBuf) > 32 {
\t\t\t\tpayloadPkts++
\t\t\t}
\t\t}
\t}
\tvar c net.PacketConn
\tvar ctx context.Context
\tvar healDevice *wgdevice.Device
\tneedRebind := false
\trebindReason := ""
\tdropForBackoff := false
\tneedDataHeal := false
\thealLog := ""
\tisTrickleTrigger := false
\tisScheduledRotate := false
\tvar trickleStamp time.Time
\tvar sendCloseCh chan struct{}
\tvar backoffWakeDelay time.Duration
\tvar backoffWakeClose chan struct{}

\tref := b.connRef.Load()
\tif !isHandshake && ref != nil && ref.pc != nil && ref.chained {
\t\tc = ref.pc
\t} else {
\t\tb.mu.Lock()
\t\tc = b.PacketConn
\t\tctx = b.ctx
\t\thealDevice = b.healDevice
\t\tsendCloseCh = b.closeCh
\t\tref = b.connRef.Load()
\t\tchained := false
\t\tif ref != nil && ref.pc == c {
\t\t\tchained = ref.chained
\t\t} else {
\t\t\tchained = isWGChainedConn(c)
\t\t}
\t\tnow := time.Now()

\t\tif c != nil && !chained && isHandshake {
\t\tif !b.backoffUntil.IsZero() && now.Before(b.backoffUntil) {
\t\t\tdropForBackoff = true
\t\t} else if !b.rebinding {
\t\t\tisWaveInFlight := !b.hsStartAt.IsZero() && now.Sub(b.hsStartAt) < 4500*time.Millisecond
\t\t\tif !isWaveInFlight {
\t\t\t\tb.hsStreak++
\t\t\t\tb.hsStartAt = now
\t\t\t\tb.hsWaveRetried = false
\t\t\t}
\t\t\ttrickleDue := !b.trickleHealAt.IsZero() && now.Sub(b.trickleHealAt) < 6*time.Second
\t\t\tb.trickleHealAt = time.Time{}
\t\t\tif wgEnableRebind && !b.hasFinalMask && b.rebindAfterBackoff {
\t\t\t\t// 退避结束后的首轮探活：强制换全新端口 + 3x QUIC-short 伪装，避免复用已死旧口
\t\t\t\tb.rebindAfterBackoff = false
\t\t\t\tneedRebind = true
\t\t\t\trebindReason = "[WG-REBIND] post-backoff probe, switched to fresh local UDP port"
\t\t\t\tb.rebinding = true
\t\t\t\tb.lastRebind = now
\t\t\t} else if wgEnableRebind && !b.hasFinalMask && trickleDue {
\t\t\t\t// [V5.6] 极端单向渗漏/限流端口劣化：强制换全新 UDP 四元组，避免 92B Type2 仍在劣化主口回包导致原地死扛
\t\t\t\tneedRebind = true
\t\t\t\trebindReason = "[WG-REBIND] degraded trickle port, switched to fresh local UDP port"
\t\t\t\tb.rebinding = true
\t\t\t\tb.lastRebind = now
\t\t\t} else if wgEnableRebind && b.hsStreak >= 3 {
\t\t\t\t// [V5.7 防限流] 连续 2 轮竞速 (~10s, 最多 6 口) 仍全灭 -> 静默退避 12s -> 22s -> 35s，避免刺激移动防火墙续期
\t\t\t\td := 12 * time.Second
\t\t\t\tif b.backoffStage == 1 {
\t\t\t\t\td = 22 * time.Second
\t\t\t\t} else if b.backoffStage >= 2 {
\t\t\t\t\td = 35 * time.Second
\t\t\t\t}
\t\t\t\tb.backoffStage++
\t\t\t\tstage := b.backoffStage
\t\t\t\tb.backoffUntil = now.Add(d)
\t\t\t\tb.rebindAfterBackoff = !b.hasFinalMask
\t\t\t\tb.hsStreak = 0
\t\t\t\tb.hsStartAt = time.Time{}
\t\t\t\tb.hsAttemptAt = time.Time{}
\t\t\t\tb.hsWaveRetried = false
\t\t\t\tb.txUnacked = 0
\t\t\t\tb.firstUnackedAt = time.Time{}
\t\t\t\tb.lastTxDataAt = time.Time{}
\t\t\t\tb.trickleWinStart = time.Time{}
\t\t\t\tb.trickleTx = 0
\t\t\t\tb.trickleRx = 0
\t\t\t\tdropForBackoff = true
\t\t\t\tbackoffWakeDelay = d
\t\t\t\tbackoffWakeClose = b.closeCh
\t\t\t\t_ = b.ewmaHealth.RecordFailure(now)
\t\t\t\terrors.LogWarning(context.Background(), "[WG-BACKOFF] confirmed cooldown after 2 race cycles (stage "+strconv.Itoa(stage)+"), silent wait ", d)
\t\t\t} else if wgEnableRebind && !b.hasFinalMask && b.hsStreak == 2 && (b.lastRebind.IsZero() || now.Sub(b.lastRebind) >= 6*time.Second) {
\t\t\t\tneedRebind = true
\t\t\t\trebindReason = "[WG-REBIND] handshake cycle missed (streak=" + strconv.Itoa(b.hsStreak) + "), switched to new local UDP port"
\t\t\t\tb.rebinding = true
\t\t\t\tb.lastRebind = now
\t\t\t} else if false && wgEnableRebind && b.hsStreak <= 1 && !b.portRotateAt.IsZero() && now.After(b.portRotateAt) {
\t\t\t\t// [V5.9.6] 禁用健康端口定时强切：长期稳定运行的端口不主动抛弃，避免打断正常会话状态
\t\t\t}
\t\t}
\t} else if c != nil && !chained && isData && wgEnableRebind && !b.rebinding {
\t\tif payloadPkts > 0 {
\t\t\tinBackoff := !b.backoffUntil.IsZero() && now.Before(b.backoffUntil)
\t\t\thsInFlight := b.hsGen > b.hsAckedGen && !b.hsStartAt.IsZero() && now.Sub(b.hsStartAt) < 4800*time.Millisecond
\t\t\tpostRebind := !b.lastRebind.IsZero() && now.Sub(b.lastRebind) < 2500*time.Millisecond
\t\t\tif inBackoff || hsInFlight || postRebind {
\t\t\t\t// [V5.9.4] 握手退避/竞速/刚换口观察期：仅清零探测计数，绝不自断 Type4 业务流量
\t\t\t\tb.txUnacked = 0
\t\t\t\tb.firstUnackedAt = time.Time{}
\t\t\t\tb.lastTxDataAt = time.Time{}
\t\t\t\tb.trickleWinStart = time.Time{}
\t\t\t\tb.trickleTx = 0
\t\t\t\tb.trickleRx = 0
\t\t\t\tb.trickleBadHits = 0
\t\t\t} else {
\t\t\t\t// 1) [V5.9.41] 真实黑洞快救与防流媒体误杀：有下行载荷(>32B)时绝不误杀；首启尚未收到任何载荷前 4包/1.8s 秒救，建流后保持 6/10包 3.4s/4.0s 防误杀
\t\t\t\trecentRx := !b.lastPayloadRxAt.IsZero() && now.Sub(b.lastPayloadRxAt) <= 15*time.Second
\t\t\t\tgapLimit := 3800 * time.Millisecond
\t\t\t\tstaleLimit := 7500 * time.Millisecond
\t\t\t\tpktNeed := 8
\t\t\t\tdurNeed := 4500 * time.Millisecond
\t\t\t\tif b.lastPayloadRxAt.IsZero() {
\t\t\t\t\tgapLimit = 2200 * time.Millisecond
\t\t\t\t\tstaleLimit = 4000 * time.Millisecond
\t\t\t\t\tpktNeed = 4
\t\t\t\t\tdurNeed = 1800 * time.Millisecond
\t\t\t\t} else if recentRx {
\t\t\t\t\tgapLimit = 4500 * time.Millisecond
\t\t\t\t\tstaleLimit = 8000 * time.Millisecond
\t\t\t\t\tpktNeed = 10
\t\t\t\t\tdurNeed = 4800 * time.Millisecond
\t\t\t\t}
\t\t\t\tidleGap := !b.lastTxDataAt.IsZero() && now.Sub(b.lastTxDataAt) > gapLimit
\t\t\t\tif idleGap {
\t\t\t\t\tb.txUnacked = 0
\t\t\t\t\tb.firstUnackedAt = now
\t\t\t\t\tb.trickleWinStart = now
\t\t\t\t\tb.trickleTx = 0
\t\t\t\t\tb.trickleRx = 0
\t\t\t\t} else if b.txUnacked == 0 || (!b.firstUnackedAt.IsZero() && b.txUnacked < pktNeed && now.Sub(b.firstUnackedAt) > staleLimit) {
\t\t\t\t\tb.txUnacked = 0
\t\t\t\t\tb.firstUnackedAt = now
\t\t\t\t}
\t\t\t\tb.lastTxDataAt = now
\t\t\t\tb.txUnacked += payloadPkts
\t\t\t\tif b.healFalseStreak > 0 && !b.lastHealAt.IsZero() && now.Sub(b.lastHealAt) >= 60*time.Second {
\t\t\t\t\tb.healFalseStreak = 0
\t\t\t\t}
\t\t\t\thealCooldown := 30 * time.Second
\t\t\t\tif b.healFalseStreak == 1 {
\t\t\t\t\thealCooldown = 45 * time.Second
\t\t\t\t} else if b.healFalseStreak >= 2 {
\t\t\t\t\thealCooldown = 60 * time.Second
\t\t\t\t}
\t\t\t\thasRecentPayload := !b.lastPayloadRxAt.IsZero() && now.Sub(b.lastPayloadRxAt) <= 3500*time.Millisecond
\t\t\t\tif b.txUnacked >= pktNeed && !b.firstUnackedAt.IsZero() &&
\t\t\t\t\tnow.Sub(b.firstUnackedAt) >= durNeed &&
\t\t\t\t\t!hasRecentPayload &&
\t\t\t\t\t(b.lastHealAt.IsZero() || now.Sub(b.lastHealAt) >= healCooldown) {
\t\t\t\t\tb.lastHealAt = now
\t\t\t\t\tb.txUnacked = 0
\t\t\t\t\tb.firstUnackedAt = time.Time{}
\t\t\t\t\tb.lastTxDataAt = time.Time{}
\t\t\t\t\tb.trickleWinStart = time.Time{}
\t\t\t\t\tb.trickleTx = 0
\t\t\t\t\tb.trickleRx = 0
\t\t\t\t\tb.trickleBadHits = 0
\t\t\t\t\tneedDataHeal = true
\t\t\t\t\tif !b.hasFinalMask && (b.healFalseStreak >= 2 || b.payloadRxSinceReb == 0) && (b.lastRebind.IsZero() || now.Sub(b.lastRebind) >= healCooldown-2*time.Second) {
\t\t\t\t\t\tb.trickleHealAt = now
\t\t\t\t\t\ttrickleStamp = now
\t\t\t\t\t\tisTrickleTrigger = true
\t\t\t\t\t\thealLog = "[WG-DATA-HEAL] repeated silent drop, switching to fresh UDP port"
\t\t\t\t\t} else {
\t\t\t\t\t\thealLog = "[WG-DATA-HEAL] 4.5s silent drop detected, testing same-port fast handshake"
\t\t\t\t\t}
\t\t\t\t} else {
\t\t\t\t\t// 2) [V5.9.21] BoringTun 认证下行真实缺包率 + 渗漏检测 ([WG-TRICKLE-HEAL])：连续 3 个独立窗口 (~7.5s) 持续严重黑洞才换口，彻底消除单次突发误杀链式连接
\t\t\t\t\tif b.trickleWinStart.IsZero() || now.Sub(b.trickleWinStart) > 4500*time.Millisecond {
\t\t\t\t\t\tb.trickleWinStart = now
\t\t\t\t\t\tb.trickleTx = 0
\t\t\t\t\t\tb.trickleRx = 0
\t\t\t\t\t}
\t\t\t\t\tb.trickleTx += payloadPkts
\t\t\t\t\tif now.Sub(b.trickleWinStart) >= 2400*time.Millisecond {
\t\t\t\t\t\twTx := b.trickleTx
\t\t\t\t\t\twRx := b.trickleRx
\t\t\t\t\t\tbtRx, btMissed, btLossPct, btFresh := wgdevice.GetRxLossSnapshot(healDevice)
\t\t\t\t\t\tuploadHealthy := btFresh && btRx >= 6 && btLossPct < 35
\t\t\t\t\t\tsevereAuthDrop := btFresh && (btRx+btMissed) >= 60 && ((btLossPct >= 88 && btRx < 16) || btLossPct >= 93)
\t\t\t\t\t\thasRecentPayload := !b.lastPayloadRxAt.IsZero() && now.Sub(b.lastPayloadRxAt) <= 5*time.Second
\t\t\t\t\t\ttrueBlackhole := !hasRecentPayload && wRx == 0 && wTx >= 48
\t\t\t\t\t\tif severeAuthDrop || trueBlackhole {
\t\t\t\t\t\t\tb.trickleBadHits++
\t\t\t\t\t\t} else if btFresh || wRx >= 1 || hasRecentPayload {
\t\t\t\t\t\t\tb.trickleBadHits = 0
\t\t\t\t\t\t}
\t\t\t\t\t\ttrickleCooldown := 60 * time.Second
\t\t\t\t\t\tif b.trickleStreak == 1 {
\t\t\t\t\t\t\ttrickleCooldown = 120 * time.Second
\t\t\t\t\t\t} else if b.trickleStreak >= 2 {
\t\t\t\t\t\t\ttrickleCooldown = 240 * time.Second
\t\t\t\t\t\t}
\t\t\t\t\t\tif b.trickleBadHits >= 3 && (severeAuthDrop || trueBlackhole) &&
\t\t\t\t\t\t\t(b.lastTrickleHealAt.IsZero() || now.Sub(b.lastTrickleHealAt) >= trickleCooldown) &&
\t\t\t\t\t\t\t(b.lastHealAt.IsZero() || now.Sub(b.lastHealAt) >= 45*time.Second) &&
\t\t\t\t\t\t\t(b.lastRebind.IsZero() || now.Sub(b.lastRebind) >= 45*time.Second) {
\t\t\t\t\t\t\tb.lastTrickleHealAt = now
\t\t\t\t\t\t\tb.lastHealAt = now
\t\t\t\t\t\t\tb.trickleStreak++
\t\t\t\t\t\t\tb.trickleBadHits = 0
\t\t\t\t\t\t\tb.trickleHealAt = now
\t\t\t\t\t\t\ttrickleStamp = now
\t\t\t\t\t\t\tb.txUnacked = 0
\t\t\t\t\t\t\tb.firstUnackedAt = time.Time{}
\t\t\t\t\t\t\tb.lastTxDataAt = time.Time{}
\t\t\t\t\t\t\tb.trickleWinStart = time.Time{}
\t\t\t\t\t\t\tb.trickleTx = 0
\t\t\t\t\t\t\tb.trickleRx = 0
\t\t\t\t\t\t\tneedDataHeal = !b.hasFinalMask
\t\t\t\t\t\t\tisTrickleTrigger = !b.hasFinalMask
\t\t\t\t\t\t\tif b.hasFinalMask {
\t\t\t\t\t\t\t\tb.trickleHealAt = time.Time{}
\t\t\t\t\t\t\t}
\t\t\t\t\t\t\tif severeAuthDrop {
\t\t\t\t\t\t\t\thealLog = "[WG-TRICKLE-HEAL] BoringTun auth RX loss=" + strconv.Itoa(btLossPct) + "% (rx=" + strconv.FormatUint(btRx, 10) + " miss=" + strconv.FormatUint(btMissed, 10) + "), switching to fresh UDP port"
\t\t\t\t\t\t\t} else {
\t\t\t\t\t\t\t\thealLog = "[WG-TRICKLE-HEAL] severe blackhole (tx=" + strconv.Itoa(wTx) + " rx=0), triggering fresh-port handshake"
\t\t\t\t\t\t\t}
\t\t\t\t\t\t} else {
\t\t\t\t\t\t\tif uploadHealthy || (!b.lastTrickleHealAt.IsZero() && now.Sub(b.lastTrickleHealAt) >= 180*time.Second) {
\t\t\t\t\t\t\t\tb.trickleStreak = 0
\t\t\t\t\t\t\t}
\t\t\t\t\t\t\tb.trickleWinStart = now
\t\t\t\t\t\t\tb.trickleTx = payloadPkts
\t\t\t\t\t\t\tb.trickleRx = 0
\t\t\t\t\t\t}
\t\t\t\t\t}
\t\t\t\t}
\t\t\t}
\t\t}
\t}
\t\tb.mu.Unlock()
\t}

\tif backoffWakeDelay > 0 && backoffWakeClose != nil {
\t\t// [V5.9.0] 消除 25s 握手恢复空窗：退避到期后主动触发新端口握手，无需傻等下一轮 5s 原生定时器
\t\tgo func(d time.Duration, ch chan struct{}) {
\t\t\tt := time.NewTimer(d + 150*time.Millisecond)
\t\t\tdefer t.Stop()
\t\t\tselect {
\t\t\tcase <-ch:
\t\t\t\treturn
\t\t\tcase <-t.C:
\t\t\t}
\t\t\tb.mu.Lock()
\t\t\tstillWaiting := b.closeCh == ch && b.PacketConn != nil && b.rebindAfterBackoff && !b.backoffUntil.IsZero() && !time.Now().Before(b.backoffUntil)
\t\t\twakeDev := b.healDevice
\t\t\tb.mu.Unlock()
\t\t\tif stillWaiting {
\t\t\t\twgdevice.ForceHandshakeAfterBackoff(wakeDev)
\t\t\t}
\t\t}(backoffWakeDelay, backoffWakeClose)
\t}

\tif needDataHeal {
\t\tif wgdevice.TriggerFastHandshake(healDevice) {
\t\t\terrors.LogWarning(context.Background(), healLog)
\t\t}
\t\tif isTrickleTrigger {
\t\t\tb.mu.Lock()
\t\t\tif !b.trickleHealAt.IsZero() && b.trickleHealAt.Equal(trickleStamp) {
\t\t\t\tb.trickleHealAt = time.Time{}
\t\t\t}
\t\t\tb.mu.Unlock()
\t\t}
\t\tif !needRebind {
\t\t\tb.mu.Lock()
\t\t\tif b.PacketConn != nil {
\t\t\t\tc = b.PacketConn
\t\t\t}
\t\t\tb.mu.Unlock()
\t\t}
\t}
\tif dropForBackoff {
\t\treturn nil
\t}
\tif needRebind {
\t\tif newConn, rerr := b.swapLocalUDP(ctx, rebindReason, false, !isScheduledRotate, sendCloseCh); rerr == nil && newConn != nil {
\t\t\tc = newConn
\t\t}
\t}
\tif c == nil {''',
                    ),
                ]

                for idx, (old, new) in enumerate(replacements, 1):
                    if old not in bind_code:
                        raise RuntimeError(f"❌ [WARP/BindSuite] 第 {idx} 处锚点未匹配，请检查 {bind_path}")
                    bind_code = bind_code.replace(old, new, 1)

                send_start = bind_code.find("func (b *bind) Send(")
                next_func = bind_code.find("\nfunc ", send_start + 1)
                send_end = len(bind_code) if next_func == -1 else next_func
                send_body = bind_code[send_start:send_end]
                tx_anchor = "\tfor i := range bufs {\n"
                write_anchor = "c.WriteTo(bufs[i], net.UDPAddrFromAddrPort(ep.(*conn.StdNetEndpoint).AddrPort))"
                if tx_anchor not in send_body or write_anchor not in send_body:
                    raise RuntimeError(f"❌ [WARP/BindSuite] 未在 {bind_path} 的 Send 函数中找到批发送/c.WriteTo 锚点")
                send_body = send_body.replace(
                    tx_anchor,
                    "\tdstUDP := b.getCachedUDPAddr(ep)\n"
                    "\tif !isHandshake && isData && payloadPkts == len(bufs) && len(bufs) > 1 {\n"
                    "\t\t// [WG-BATCH-TX-V5.9.58] 批发送快路径先统一写入 WARP 3字节 reserved client_id，再交由 sendmmsg/逐包发送\n"
                    "\t\tfor i := range bufs {\n"
                    "\t\t\tif len(bufs[i]) > 3 {\n"
                    "\t\t\t\tbufs[i][1] = 0\n"
                    "\t\t\t\tbufs[i][2] = 0\n"
                    "\t\t\t\tbufs[i][3] = 0\n"
                    "\t\t\t\tcopy(bufs[i][1:4], b.reserved[:])\n"
                    "\t\t\t}\n"
                    "\t\t}\n"
                    "\t\treturn b.sendWGPacketBatch(c, bufs, dstUDP)\n"
                    "\t}\n"
                    "\tfor i := range bufs {\n",
                    1,
                ).replace(write_anchor, "b.writeWGPacket(c, bufs[i], dstUDP)", 1)
                bind_code = bind_code[:send_start] + send_body + bind_code[send_end:]

                go_bool = lambda v: "true" if v else "false"
                bind_helpers = '''

const (
\twgEnableRebind    = __REBIND__
\twgEnableJunk      = __JUNK__
\twgEnableUDPBuf    = __UDPBUF__
\twgEnableObfs      = __OBFS__
\twgDupSmallMaxLen   = 352 // [V5.9.0 流畅交互保护] 适配0~96B AEAD轻量填充后的SYN/DNS/HTTP2，保护网页并发首包同时大流量自动退让
\twgDupSmallRatePps  = 35
\twgDupSmallBurst    = 16.0
\twgDupSmallMinMs    = 12
\twgDupSmallJitterMs = 13
)

type wgDupItem struct {
\tdata   []byte
\taddr   net.Addr
\tsendAt time.Time
}

type wgShadowReply struct {
\tdata []byte
\taddr net.Addr
}

// [WG-INSTANCE-HEAL-V5.9.14] 每个 bind 只操作所属设备，避免其他节点一起重握。
func (b *bind) SetWGDevice(d *wgdevice.Device) {
\tb.mu.Lock()
\tb.healDevice = d
\tb.mu.Unlock()
}

// [WG-FINALMASK-V5.9.25] 标记当前 WireGuard 节点是否启用了外层 FinalMask；启用时不叠加假 QUIC/CPS 诱饵与重复影子连接
func (b *bind) SetFinalMask(enabled bool) {
\tb.mu.Lock()
\tb.hasFinalMask = enabled
\tif ref := b.connRef.Load(); ref != nil {
\t\tb.connRef.Store(&wgConnRef{pc: ref.pc, chained: ref.chained, finalMask: enabled})
\t}
\tb.mu.Unlock()
}

type wgConnRef struct {
\tpc        net.PacketConn
\tchained   bool
\tfinalMask bool
}

type wgCachedAddr struct {
\tap  netip.AddrPort
\tudp *net.UDPAddr
}

type wgCachedRxEP struct {
\tap netip.AddrPort
\tep *conn.StdNetEndpoint
}

func (b *bind) getCachedUDPAddr(ep conn.Endpoint) *net.UDPAddr {
\tap := ep.(*conn.StdNetEndpoint).AddrPort
\tif c := b.cachedTxAddr.Load(); c != nil && c.ap == ap {
\t\treturn c.udp
\t}
\tudp := net.UDPAddrFromAddrPort(ap)
\tb.cachedTxAddr.Store(&wgCachedAddr{ap: ap, udp: udp})
\treturn udp
}

func (b *bind) getCachedRxEndpointAP(ap netip.AddrPort) conn.Endpoint {
\tif !ap.IsValid() {
\t\treturn nil
\t}
\tif c := b.cachedRxEP.Load(); c != nil && c.ap == ap {
\t\treturn c.ep
\t}
\tep := &conn.StdNetEndpoint{AddrPort: ap}
\tb.cachedRxEP.Store(&wgCachedRxEP{ap: ap, ep: ep})
\treturn ep
}

func (b *bind) getCachedRxEndpoint(addr net.Addr) conn.Endpoint {
\tif uaddr, ok := addr.(*net.UDPAddr); ok && uaddr != nil {
\t\treturn b.getCachedRxEndpointAP(uaddr.AddrPort())
\t}
\treturn b.parseWGAddrEndpoint(addr)
}

func (b *bind) parseWGAddrEndpoint(addr net.Addr) conn.Endpoint {
\tif addr == nil {
\t\treturn nil
\t}
\tif uaddr, ok := addr.(*net.UDPAddr); ok && uaddr != nil {
\t\treturn &conn.StdNetEndpoint{AddrPort: uaddr.AddrPort()}
\t}
\tif ep, perr := b.ParseEndpoint(addr.String()); perr == nil {
\t\treturn ep
\t}
\treturn nil
}

// onOSRouteChanged 在 OS 路由变化去抖后检查链路是否卡顿/退避；仅在异常时换口重握，绝不误杀健康连接。
func (b *bind) onOSRouteChanged() {
\tnow := time.Now()
\tb.mu.Lock()
\tc := b.PacketConn
\tctx := b.ctx
\tdev := b.healDevice
\troamCloseCh := b.closeCh
\tif c == nil || isWGChainedConn(c) || b.hasFinalMask || !wgEnableRebind || b.rebinding || dev == nil {
\t\tb.mu.Unlock()
\t\treturn
\t}
\tif !b.lastRxAt.IsZero() && now.Sub(b.lastRxAt) < 1200*time.Millisecond {
\t\tb.mu.Unlock()
\t\treturn
\t}
\tif !b.lastRebind.IsZero() && now.Sub(b.lastRebind) < 4*time.Second {
\t\tb.mu.Unlock()
\t\treturn
\t}
\tinBackoff := !b.backoffUntil.IsZero() && now.Before(b.backoffUntil)
\thasStalledTx := b.txUnacked > 0 || (!b.lastTxDataAt.IsZero() && now.Sub(b.lastTxDataAt) < 10*time.Second)
\tif !inBackoff && !hasStalledTx {
\t\tb.mu.Unlock()
\t\treturn
\t}
\tb.rebinding = true
\tb.lastRebind = now
\tb.backoffUntil = time.Time{}
\tb.rebindAfterBackoff = false
\tb.hsStreak = 0
\tb.txUnacked = 0
\tb.firstUnackedAt = time.Time{}
\tb.mu.Unlock()

\tif _, err := b.swapLocalUDP(ctx, "[WG-ROUTE-ROAM] OS route changed on stalled link, switched to fresh UDP port", true, true, roamCloseCh); err == nil {
\t\twgdevice.ForceHandshakeAfterBackoff(dev)
\t}
}

func (b *bind) scheduleWGDelayedPacket(delay time.Duration, addr net.Addr, ch <-chan struct{}, buildFn func() []byte) {
\tif addr == nil || buildFn == nil {
\t\treturn
\t}
\tgo func() {
\t\tif delay > 0 {
\t\t\tt := time.NewTimer(delay)
\t\t\tdefer t.Stop()
\t\t\tif ch != nil {
\t\t\t\tselect {
\t\t\t\tcase <-ch:
\t\t\t\t\treturn
\t\t\t\tcase <-t.C:
\t\t\t\t}
\t\t\t} else {
\t\t\t\t<-t.C
\t\t\t}
\t\t}
\t\tb.mu.Lock()
\t\tcur := b.PacketConn
\t\tmuted := !b.backoffUntil.IsZero() && time.Now().Before(b.backoffUntil)
\t\tb.mu.Unlock()
\t\tif cur != nil && !muted {
\t\t\tif pkt := buildFn(); len(pkt) > 0 {
\t\t\t\t_, _ = cur.WriteTo(pkt, addr)
\t\t\t}
\t\t}
\t}()
}

func closeWGConnDelayed(oc net.PacketConn, delay time.Duration, ch <-chan struct{}) {
\tif oc == nil {
\t\treturn
\t}
\tgo func() {
\t\tt := time.NewTimer(delay)
\t\tdefer t.Stop()
\t\tif ch != nil {
\t\t\tselect {
\t\t\tcase <-ch:
\t\t\tcase <-t.C:
\t\t\t}
\t\t} else {
\t\t\t<-t.C
\t\t}
\t\t_ = oc.Close()
\t}()
}

// isValidShadowType2Packet 校验影子端口 Type 2 回包的 receiver_index 与对端来源地址。
// [V5.9.14 修复] 不限制 buf[1..3] 为全零，确保兼容 Cloudflare WARP 的 3 字节 reserved 字段。
func isValidShadowType2Packet(buf []byte, senderIdx uint32, expectedAddr netip.AddrPort, raddr net.Addr) bool {
\tif len(buf) != 92 || buf[0] != 2 {
\t\treturn false
\t}
\tif binary.LittleEndian.Uint32(buf[8:12]) != senderIdx {
\t\treturn false
\t}
\tif expectedAddr.IsValid() && raddr != nil {
\t\tvar got netip.AddrPort
\t\tif ua, ok := raddr.(*net.UDPAddr); ok && ua != nil {
\t\t\tgot = ua.AddrPort()
\t\t} else if ap, perr := netip.ParseAddrPort(raddr.String()); perr == nil {
\t\t\tgot = ap
\t\t}
\t\tif got.IsValid() && netip.AddrPortFrom(got.Addr().Unmap(), got.Port()) != netip.AddrPortFrom(expectedAddr.Addr().Unmap(), expectedAddr.Port()) {
\t\t\treturn false
\t\t}
\t}
\treturn true
}

func isWGChainedConn(c net.PacketConn) bool {
\tif c == nil {
\t\treturn false
\t}
\tua, ok := c.LocalAddr().(*net.UDPAddr)
\treturn !ok || ua == nil || ua.Port == 0
}

func tuneWGUDPBuf(c net.PacketConn) {
\tif !wgEnableUDPBuf || c == nil {
\t\treturn
\t}
\ttype bufSetter interface {
\t\tSetReadBuffer(int) error
\t\tSetWriteBuffer(int) error
\t}
\tif s, ok := c.(bufSetter); ok {
\t\t// [V5.9.61] 将 UDP Socket 收发缓冲提升至 12 MiB（系统上限自动裁剪），匹配 8MB/32MB gVisor 窗口突发吸收零尾丢
\t\t_ = s.SetReadBuffer(12 * 1024 * 1024)
\t\t_ = s.SetWriteBuffer(12 * 1024 * 1024)
\t}
}

var wgQUICv1InitialSalt = [20]byte{
\t0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
\t0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

func wgHKDFExtract(salt, ikm []byte) []byte {
\tmac := hmac.New(sha256.New, salt)
\tmac.Write(ikm)
\treturn mac.Sum(nil)
}

func wgHKDFExpandLabel(secret []byte, label string, outLen int) []byte {
\tfullLabel := "tls13 " + label
\thkdfLabel := make([]byte, 0, 2+1+len(fullLabel)+1)
\thkdfLabel = append(hkdfLabel, byte(outLen>>8), byte(outLen), byte(len(fullLabel)))
\thkdfLabel = append(hkdfLabel, fullLabel...)
\thkdfLabel = append(hkdfLabel, 0x00)
\tmac := hmac.New(sha256.New, secret)
\tmac.Write(hkdfLabel)
\tmac.Write([]byte{0x01})
\treturn mac.Sum(nil)[:outLen]
}

func buildQUICTLSClientHello(scid []byte) []byte {
\t// [WG-OBFS-V5.9.29] Chrome 110+ HTTP/3 扩展集：RFC 8701 GREASE (密码/组/版本/首尾扩展) + 随机扩展乱序 + 完整 QUIC 传输参数
\tsnis := [...]string{
\t\t"cloudflare.com",
\t\t"www.cloudflare.com",
\t\t"one.one.one.one",
\t\t"cloudflare-dns.com",
\t\t"dash.cloudflare.com",
\t\t"workers.cloudflare.com",
\t\t"speed.cloudflare.com",
\t\t"cloudflare-quic.com",
\t}
\tsni := snis[mrand.IntN(len(snis))]
\tsniBytes := []byte(sni)

\twgGrease := [...]uint16{
\t\t0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
\t\t0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
\t}
\tgCipher := wgGrease[mrand.IntN(len(wgGrease))]
\tgGroup := wgGrease[mrand.IntN(len(wgGrease))]
\tgVer := wgGrease[mrand.IntN(len(wgGrease))]
\tgExt1 := wgGrease[mrand.IntN(len(wgGrease))]
\tgExt2 := wgGrease[(mrand.IntN(len(wgGrease)-1)+1)%len(wgGrease)]
\tif gExt2 == gExt1 {
\t\tgExt2 = wgGrease[(int(gExt1>>12)+3)%len(wgGrease)]
\t}

\textList := make([][]byte, 0, 8)

\t// 1) server_name (0x0000)
\tlistLen := 3 + len(sniBytes)
\textLen := 2 + listLen
\te1 := make([]byte, 0, 4+extLen)
\te1 = append(e1, 0x00, 0x00, byte(extLen>>8), byte(extLen), byte(listLen>>8), byte(listLen), 0x00, byte(len(sniBytes)>>8), byte(len(sniBytes)))
\te1 = append(e1, sniBytes...)
\textList = append(extList, e1)

\t// 2) supported_groups (0x000a): GREASE, x25519, secp256r1
\textList = append(extList, []byte{0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, byte(gGroup >> 8), byte(gGroup), 0x00, 0x1d, 0x00, 0x17})

\t// 3) application_layer_protocol_negotiation (0x0010): h3
\textList = append(extList, []byte{0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '3'})

\t// 4) signature_algorithms (0x000d)
\textList = append(extList, []byte{0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01})

\t// 5) psk_key_exchange_modes (0x002d): psk_dhe_ke
\textList = append(extList, []byte{0x00, 0x2d, 0x00, 0x02, 0x01, 0x01})

\t// 6) supported_versions (0x002b): GREASE, TLS 1.3
\textList = append(extList, []byte{0x00, 0x2b, 0x00, 0x05, 0x04, byte(gVer >> 8), byte(gVer), 0x03, 0x04})

\t// 7) key_share (0x0033): GREASE 1B share + X25519 random 32B public key
\tvar pubKey [32]byte
\t_, _ = crand.Read(pubKey[:])
\te7 := make([]byte, 0, 47)
\te7 = append(e7, 0x00, 0x33, 0x00, 0x2b, 0x00, 0x29, byte(gGroup>>8), byte(gGroup), 0x00, 0x01, 0x00, 0x00, 0x1d, 0x00, 0x20)
\te7 = append(e7, pubKey[:]...)
\textList = append(extList, e7)

\t// 8) quic_transport_parameters (0x0039)
\ttp := make([]byte, 0, 56)
\ttp = append(tp, 0x01, 0x02, 0x67, 0x10)             // max_idle_timeout = 10000ms
\ttp = append(tp, 0x03, 0x02, 0x45, 0xc0)             // max_udp_payload_size = 1472
\ttp = append(tp, 0x04, 0x04, 0x80, 0x10, 0x00, 0x00) // initial_max_data = 1MB
\ttp = append(tp, 0x05, 0x04, 0x80, 0x08, 0x00, 0x00) // initial_max_stream_data_bidi_local = 512KB
\ttp = append(tp, 0x06, 0x04, 0x80, 0x08, 0x00, 0x00) // initial_max_stream_data_bidi_remote = 512KB
\ttp = append(tp, 0x07, 0x04, 0x80, 0x08, 0x00, 0x00) // initial_max_stream_data_uni = 512KB
\ttp = append(tp, 0x08, 0x02, 0x40, 0x64)             // initial_max_streams_bidi = 100
\ttp = append(tp, 0x09, 0x02, 0x40, 0x64)             // initial_max_streams_uni = 100
\ttp = append(tp, 0x0e, 0x01, 0x04)                   // active_connection_id_limit = 4
\ttp = append(tp, 0x0f, byte(len(scid)))              // initial_source_connection_id
\ttp = append(tp, scid...)
\te8 := make([]byte, 0, 4+len(tp))
\te8 = append(e8, 0x00, 0x39, byte(len(tp)>>8), byte(len(tp)))
\te8 = append(e8, tp...)
\textList = append(extList, e8)

\t// Chrome 110+ 随机洗牌扩展顺序，避免固定 JA4/TLS 指纹序列特征
\tmrand.Shuffle(len(extList), func(i, j int) {
\t\textList[i], extList[j] = extList[j], extList[i]
\t})

\texts := make([]byte, 0, 320)
\t// 首尾 GREASE 扩展
\texts = append(exts, byte(gExt1>>8), byte(gExt1), 0x00, 0x00)
\tfor _, ext := range extList {
\t\texts = append(exts, ext...)
\t}
\texts = append(exts, byte(gExt2>>8), byte(gExt2), 0x00, 0x01, 0x00)

\tvar rnd [32]byte
\t_, _ = crand.Read(rnd[:])
\tbody := make([]byte, 0, 64+len(exts))
\tbody = append(body, 0x03, 0x03) // legacy_version TLS 1.2
\tbody = append(body, rnd[:]...)
\tbody = append(body, 0x00) // empty legacy_session_id (QUIC TLS 1.3)
\tbody = append(body, 0x00, 0x08, byte(gCipher>>8), byte(gCipher), 0x13, 0x01, 0x13, 0x02, 0x13, 0x03)
\tbody = append(body, 0x01, 0x00) // legacy_compression_methods
\tbody = append(body, byte(len(exts)>>8), byte(len(exts)))
\tbody = append(body, exts...)

\tbodyLen := len(body)
\ths := make([]byte, 4+bodyLen)
\ths[0] = 0x01
\ths[1] = byte(bodyLen >> 16)
\ths[2] = byte(bodyLen >> 8)
\ths[3] = byte(bodyLen)
\tcopy(hs[4:], body)
\treturn hs
}

func buildQUICShortPacket() []byte {
\t// [WG-OBFS-V5.9.28] 模拟真实 QUIC 1-RTT 双模态包长熵(75% ACK/控制短包 + 25% 中型数据帧)，且严格确保 len%16 != 0
\tsize := 53 + mrand.IntN(247)
\tif mrand.IntN(4) == 0 {
\t\tsize = 401 + mrand.IntN(599)
\t}
\tif size%16 == 0 {
\t\tsize += 1 + mrand.IntN(15)
\t}
\tpkt := make([]byte, size)
\t_, _ = crand.Read(pkt)
\tpkt[0] = 0x40 | byte(mrand.IntN(64))
\treturn pkt
}

func buildQUICInitialPacket() []byte {
\t// [WG-OBFS-V5.9.28] 按 RFC 9001 固定盐实时派生 Initial 密钥，标准 8/12/16B DCID，构造真实加密 HTTP/3 QUIC v1 Initial
\tsize := 1200 + mrand.IntN(65)
\tdcidLens := [...]int{8, 12, 16}
\tdcidLen := dcidLens[mrand.IntN(len(dcidLens))]
\tscidLen := 0
\tif mrand.IntN(2) == 1 {
\t\tscidLen = 8
\t}
\tdcid := make([]byte, dcidLen)
\t_, _ = crand.Read(dcid)
\tscid := make([]byte, scidLen)
\tif scidLen > 0 {
\t\t_, _ = crand.Read(scid)
\t}

\tch := buildQUICTLSClientHello(scid)
\tchLen := len(ch)
\tcryptoFrame := make([]byte, 4+chLen)
\tcryptoFrame[0] = 0x06 // CRYPTO frame
\tcryptoFrame[1] = 0x00 // offset = 0
\tcryptoFrame[2] = 0x40 | byte((chLen>>8)&0x3F)
\tcryptoFrame[3] = byte(chLen & 0xFF)
\tcopy(cryptoFrame[4:], ch)

\tpnLen := 2
\theaderBeforeLen := 8 + dcidLen + scidLen
\tpnOffset := headerBeforeLen + 2
\tplaintextLen := size - pnOffset - pnLen - 16
\tif plaintextLen < len(cryptoFrame) {
\t\tsize += len(cryptoFrame) - plaintextLen
\t\tplaintextLen = len(cryptoFrame)
\t}
\tplaintext := make([]byte, plaintextLen)
\tcopy(plaintext, cryptoFrame)

\tpkt := make([]byte, size)
\tpkt[0] = 0xC1 // Long Header, Fixed=1, Initial=0, 2-byte PN
\tpkt[1] = 0x00
\tpkt[2] = 0x00
\tpkt[3] = 0x00
\tpkt[4] = 0x01
\tpos := 5
\tpkt[pos] = byte(dcidLen)
\tpos++
\tcopy(pkt[pos:], dcid)
\tpos += dcidLen
\tpkt[pos] = byte(scidLen)
\tpos++
\tif scidLen > 0 {
\t\tcopy(pkt[pos:], scid)
\t\tpos += scidLen
\t}
\tpkt[pos] = 0x00 // token length = 0
\trem := size - pnOffset
\tpkt[pnOffset-2] = 0x40 | byte((rem>>8)&0x3F)
\tpkt[pnOffset-1] = byte(rem & 0xFF)
\tbinary.BigEndian.PutUint16(pkt[pnOffset:], uint16(mrand.IntN(4)))

\tinitSec := wgHKDFExtract(wgQUICv1InitialSalt[:], dcid)
\tclientIn := wgHKDFExpandLabel(initSec, "client in", 32)
\tquicKey := wgHKDFExpandLabel(clientIn, "quic key", 16)
\tquicIV := wgHKDFExpandLabel(clientIn, "quic iv", 12)
\tquicHP := wgHKDFExpandLabel(clientIn, "quic hp", 16)

\taesBlock, err := aes.NewCipher(quicKey)
\tif err != nil {
\t\t_, _ = crand.Read(pkt[pnOffset+pnLen:])
\t\treturn pkt
\t}
\tgcm, err := cipher.NewGCM(aesBlock)
\tif err != nil {
\t\t_, _ = crand.Read(pkt[pnOffset+pnLen:])
\t\treturn pkt
\t}
\tnonce := make([]byte, 12)
\tcopy(nonce, quicIV)
\tnonce[10] ^= pkt[pnOffset]
\tnonce[11] ^= pkt[pnOffset+1]
\tct := gcm.Seal(nil, nonce, plaintext, pkt[:pnOffset+pnLen])
\tcopy(pkt[pnOffset+pnLen:], ct)

\tif hpBlock, hpErr := aes.NewCipher(quicHP); hpErr == nil {
\t\tvar mask [16]byte
\t\thpBlock.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
\t\tpkt[0] ^= mask[0] & 0x0F
\t\tpkt[pnOffset] ^= mask[1]
\t\tpkt[pnOffset+1] ^= mask[2]
\t}
\treturn pkt
}

func sendWGHandshakeJunk(c net.PacketConn, ep conn.Endpoint) {
\tif c == nil || ep == nil {
\t\treturn
\t}
\taddr, err := net.ResolveUDPAddr("udp", ep.DstToString())
\tif err != nil {
\t\treturn
\t}
\t_, _ = c.WriteTo(buildQUICInitialPacket(), addr)
\ttime.Sleep(time.Duration(10+mrand.IntN(15)) * time.Millisecond)
\t_, _ = c.WriteTo(buildQUICShortPacket(), addr)
\tif mrand.IntN(2) == 1 {
\t\ttime.Sleep(time.Duration(6+mrand.IntN(11)) * time.Millisecond)
\t\t_, _ = c.WriteTo(buildQUICShortPacket(), addr)
\t}
\ttime.Sleep(time.Duration(5+mrand.IntN(8)) * time.Millisecond)
\terrors.LogDebug(context.Background(), "[WG-JUNK] sent RFC9001 QUIC-Initial(1200B+) + non-mod16 QUIC-Short cover packets on fresh UDP port")
}
func (b *bind) swapLocalUDP(ctx context.Context, logMsg string, notifyRoam bool, afterRebind bool, expectedCloseCh chan struct{}) (net.PacketConn, error) {
\trebindCtx := context.Background()
\tif ctx != nil {
\t\trebindCtx = context.WithoutCancel(ctx)
\t}
\tnewConn, rerr := b.listenFunc(rebindCtx)
\tb.mu.Lock()
\tb.rebinding = false
\tbindClosed := b.closeCh == nil || (expectedCloseCh != nil && b.closeCh != expectedCloseCh)
\tif !bindClosed {
\t\tselect {
\t\tcase <-b.closeCh:
\t\t\tbindClosed = true
\t\tdefault:
\t\t}
\t}
\tif rerr == nil && !bindClosed && b.PacketConn != nil {
\t\toldConn := b.PacketConn
\t\ttuneWGUDPBuf(newConn)
\t\tb.PacketConn = newConn
\t\tb.connRef.Store(&wgConnRef{pc: newConn, chained: isWGChainedConn(newConn), finalMask: b.hasFinalMask})
\t\tb.portFresh = true
\t\tb.hsAfterRebind = afterRebind
\t\tb.payloadRxSinceReb = 0
\t\tb.healFalseStreak = 0
\t\tb.hsWaveRetried = false
\t\t// [WG-BIND-V5.9.67] 原子作废旧端口在途影子探测与积压 Type 2，彻底消除换口与影子接管互踩裂脑
\t\tb.hsGen++
\t\tb.hsAckedGen = b.hsGen
\t\tif b.shadowType2Ch != nil {
\t\t\tfor {
\t\t\t\tselect {
\t\t\t\tcase <-b.shadowType2Ch:
\t\t\t\tdefault:
\t\t\t\t\tgoto drainedShadowCh
\t\t\t\t}
\t\t\t}
\t\tdrainedShadowCh:
\t\t}
\t\tnowRot := time.Now()
\t\tb.lastRebind = nowRot
\t\tb.portRotateAt = nowRot.Add(time.Duration(720+mrand.IntN(241)) * time.Second)
\t\tcloseCh := b.closeCh
\t\tb.mu.Unlock()
\t\t_ = oldConn.SetReadDeadline(time.Now())
\t\tcloseWGConnDelayed(oldConn, 5*time.Second, closeCh)
\t\tif notifyRoam {
\t\t\terrors.WGRoamGen.Add(1)
\t\t}
\t\terrors.LogWarning(context.Background(), logMsg)
\t\treturn newConn, nil
\t}
\tb.mu.Unlock()
\tif newConn != nil {
\t\t_ = newConn.Close()
\t}
\tif rerr != nil {
\t\terrors.LogWarningInner(context.Background(), rerr, "[WG-REBIND] rebind failed")
\t} else if bindClosed {
\t\treturn nil, net.ErrClosed
\t}
\treturn nil, rerr
}

func (b *bind) wgDupWorker(ch <-chan wgDupItem, closeCh <-chan struct{}) {
\tfor {
\t\tselect {
\t\tcase <-closeCh:
\t\t\treturn
\t\tcase item := <-ch:
\t\t\tif wait := time.Until(item.sendAt); wait > 0 {
\t\t\t\tt := time.NewTimer(wait)
\t\t\t\tselect {
\t\t\t\tcase <-closeCh:
\t\t\t\t\tt.Stop()
\t\t\t\t\treturn
\t\t\t\tcase <-t.C:
\t\t\t\t}
\t\t\t}
\t\t\tvar pc net.PacketConn
\t\t\tif ref := b.connRef.Load(); ref != nil && ref.pc != nil {
\t\t\t\tpc = ref.pc
\t\t\t} else {
\t\t\t\tb.mu.Lock()
\t\t\t\tpc = b.PacketConn
\t\t\t\tb.mu.Unlock()
\t\t\t}
\t\t\tif pc != nil && item.addr != nil {
\t\t\t\t_, _ = pc.WriteTo(item.data, item.addr)
\t\t\t}
\t\t}
\t}
}

func (b *bind) maybeScheduleSmallDup(p []byte, addr net.Addr) {
\treturn // [WG-BIND-V5.9.37] 禁用 Type4 重复包机制，消除 anti-replay 丢包与发包锁争抢
\tif len(p) <= 32 || addr == nil {
\t\treturn
\t}
\tnow := time.Now()
\tnowNano := now.UnixNano()
\twinStart := b.dupBurstWinNano.Load()
\tif winStart == 0 || nowNano-winStart > int64(150*time.Millisecond) {
\t\tif b.dupBurstWinNano.CompareAndSwap(winStart, nowNano) {
\t\t\tb.dupBurstPktsA.Store(1)
\t\t} else {
\t\t\tb.dupBurstPktsA.Add(1)
\t\t}
\t} else if b.dupBurstPktsA.Add(1) > 28 {
\t\t// [V5.9.26] 无锁突发退让：大流量高速传输 (>28包/150ms) 零锁直接跳过
\t\tb.dupBulkUntilNano.Store(now.Add(450 * time.Millisecond).UnixNano())
\t}
\tif len(p) < 64 || len(p) > wgDupSmallMaxLen {
\t\treturn
\t}
\tif bulkUntil := b.dupBulkUntilNano.Load(); bulkUntil > 0 && nowNano < bulkUntil {
\t\treturn
\t}

\tb.mu.Lock()
\thsInFlight := b.hsGen > b.hsAckedGen && !b.hsStartAt.IsZero() && now.Sub(b.hsStartAt) < 4800*time.Millisecond
\tif b.dupCh == nil || hsInFlight || (!b.backoffUntil.IsZero() && now.Before(b.backoffUntil)) {
\t\tb.mu.Unlock()
\t\treturn
\t}
\tif b.dupLast.IsZero() {
\t\tb.dupLast = now
\t\tb.dupTokens = wgDupSmallBurst
\t} else {
\t\telapsed := now.Sub(b.dupLast).Seconds()
\t\tif elapsed > 0 {
\t\t\tb.dupTokens += elapsed * wgDupSmallRatePps
\t\t\tif b.dupTokens > wgDupSmallBurst {
\t\t\t\tb.dupTokens = wgDupSmallBurst
\t\t\t}
\t\t\tb.dupLast = now
\t\t}
\t}
\tif b.dupTokens < 1.0 {
\t\tb.mu.Unlock()
\t\treturn
\t}
\tb.dupTokens -= 1.0
\tch := b.dupCh
\tb.mu.Unlock()

\tcp := make([]byte, len(p))
\tcopy(cp, p)
\tselect {
\tcase ch <- wgDupItem{data: cp, addr: addr, sendAt: now.Add(time.Duration(wgDupSmallMinMs+mrand.IntN(wgDupSmallJitterMs)) * time.Millisecond)}:
\tdefault:
\t}
}

func (b *bind) isHSActive(gen uint64) (net.PacketConn, bool) {
\tb.mu.Lock()
\tdefer b.mu.Unlock()
\tif b.PacketConn == nil || b.rebinding || b.closeCh == nil || b.hsGen != gen || b.hsAckedGen >= gen {
\t\treturn nil, false
\t}
\tselect {
\tcase <-b.closeCh:
\t\treturn nil, false
\tdefault:
\t}
\tif !b.backoffUntil.IsZero() && time.Now().Before(b.backoffUntil) {
\t\treturn nil, false
\t}
\treturn b.PacketConn, true
}

// wgShadowProbe 在独立全新本地 UDP 端口上发送 3x QUIC-short 伪装 + Type 1 握手（单协程分步超时+40ms补发第2份），
// 谁先收到 Type 2 谁原子接管 b.PacketConn，彻底消除主端口被杀或 120s Rekey 时的裂脑与黑洞。
func (b *bind) wgShadowProbe(gen uint64, pkt []byte, addr net.Addr, startAt time.Time, closeCh chan struct{}) {
\tb.mu.Lock()
\tif b.PacketConn == nil || b.rebinding || b.closeCh != closeCh || b.hsGen != gen || b.hsAckedGen >= gen {
\t\tb.mu.Unlock()
\t\treturn
\t}
\tctx := b.ctx
\tb.mu.Unlock()

\tprobeCtx := context.Background()
\tif ctx != nil {
\t\tprobeCtx = context.WithoutCancel(ctx)
\t}
\tsc, err := b.listenFunc(probeCtx)
\tif err != nil || sc == nil {
\t\treturn
\t}
\ttuneWGUDPBuf(sc)

\tsleepShadow := func(d time.Duration) bool {
\t\tt := time.NewTimer(d)
\t\tdefer t.Stop()
\t\tselect {
\t\tcase <-closeCh:
\t\t\treturn false
\t\tcase <-t.C:
\t\t\treturn true
\t\t}
\t}

\tadopted := false
\tdefer func() {
\t\tif !adopted {
\t\t\t_ = sc.Close()
\t\t}
\t}()

\t// [WG-DUAL-HS-V5.9.56] 影子口与主口互补交替：奇数轮(首轮主口已发诱饵)发纯净 Type1，偶数轮发诱饵 Type1，兼容严查伪装 QUIC 的 NAT64/DPI 与查裸 Type1 的 ISP
\tif wgEnableJunk && (gen%2 == 0) {
\t\tif _, ok := b.isHSActive(gen); !ok {
\t\t\treturn
\t\t}
\t\t_, _ = sc.WriteTo(buildQUICInitialPacket(), addr)
\t\tif !sleepShadow(time.Duration(2+mrand.IntN(3)) * time.Millisecond) {
\t\t\treturn
\t\t}
\t\tif _, ok := b.isHSActive(gen); !ok {
\t\t\treturn
\t\t}
\t\t_, _ = sc.WriteTo(BuildQUICHandshakeCoverPacket(), addr)
\t\tif !sleepShadow(time.Duration(2+mrand.IntN(3)) * time.Millisecond) {
\t\t\treturn
\t\t}
\t}

\tif _, ok := b.isHSActive(gen); !ok {
\t\treturn
\t}
\tvar senderIdx uint32
\tif len(pkt) >= 8 {
\t\tsenderIdx = binary.LittleEndian.Uint32(pkt[4:8])
\t}
\tvar expectedAddr netip.AddrPort
\tif ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
\t\texpectedAddr = ua.AddrPort()
\t} else if addr != nil {
\t\tif ap, perr := netip.ParseAddrPort(addr.String()); perr == nil {
\t\t\texpectedAddr = ap
\t\t}
\t}
\tprobeSentAt := time.Now()
\t_, _ = sc.WriteTo(pkt, addr)

\tbuf := make([]byte, 256)
\t// [V5.9.1] 禁止 RTT 内重复发同份 Type1，防止 WARP/NAT64 多核入口覆写 Keypair 导致握手成功却 tx>0 rx=0
\tfinalDeadline := time.Now().Add(1800 * time.Millisecond)
\t_ = sc.SetReadDeadline(finalDeadline)
\tfor {
\t\tif _, ok := b.isHSActive(gen); !ok {
\t\t\treturn
\t\t}
\t\tn, raddr, rerr := sc.ReadFrom(buf)
\t\tif rerr != nil {
\t\t\treturn
\t\t}
\t\tif isValidShadowType2Packet(buf[:n], senderIdx, expectedAddr, raddr) {
\t\t\tnowWin := time.Now()
\t\t\treply := make([]byte, n)
\t\t\tcopy(reply, buf[:n])
\t\t\tb.mu.Lock()
\t\t\tprobeAborted := b.PacketConn == nil || b.rebinding || b.closeCh != closeCh || b.hsGen != gen || b.hsAckedGen >= gen
\t\t\tif !probeAborted {
\t\t\t\tselect {
\t\t\t\tcase <-closeCh:
\t\t\t\t\tprobeAborted = true
\t\t\t\tdefault:
\t\t\t\t}
\t\t\t}
\t\t\tif probeAborted {
\t\t\t\tb.mu.Unlock()
\t\t\t\treturn
\t\t\t}
\t\t\t_ = sc.SetReadDeadline(time.Time{})
\t\t\tshCh := b.shadowType2Ch
\t\t\tif shCh != nil {
\t\t\t\tselect {
\t\t\t\tcase shCh <- wgShadowReply{data: reply, addr: raddr}:
\t\t\t\tdefault:
\t\t\t\t\tselect {
\t\t\t\t\tcase <-shCh:
\t\t\t\t\tdefault:
\t\t\t\t\t}
\t\t\t\t\tselect {
\t\t\t\t\tcase shCh <- wgShadowReply{data: reply, addr: raddr}:
\t\t\t\t\tdefault:
\t\t\t\t\t}
\t\t\t\t}
\t\t\t}
\t\t\toldConn := b.PacketConn
\t\t\tb.PacketConn = sc
\t\t\tb.connRef.Store(&wgConnRef{pc: sc, chained: isWGChainedConn(sc), finalMask: b.hasFinalMask})
\t\t\tb.portFresh = false
\t\t\tb.payloadRxSinceReb = 0
\t\t\tb.lastRebind = nowWin
\t\t\tb.portRotateAt = nowWin.Add(time.Duration(720+mrand.IntN(241)) * time.Second)
\t\t\tb.lastRxAt = nowWin
\t\t\tb.txUnacked = 0
\t\t\tb.firstUnackedAt = time.Time{}
\t\t\tb.lastTxDataAt = time.Time{}
\t\t\tb.hsStreak = 0
\t\t\tb.hsStartAt = time.Time{}
\t\t\tb.hsAttemptAt = time.Time{}
\t\t\tb.hsWaveRetried = false
\t\t\tb.backoffStage = 0
\t\t\tb.backoffUntil = time.Time{}
\t\t\tb.rebindAfterBackoff = false
\t\t\tb.hsAckedGen = gen
\t\t\tb.hsFromDataHeal = false
\t\t\tb.hsAfterRebind = false
\t\t\tb.healFalseStreak = 0
\t\t\tb.trickleWinStart = time.Time{}
\t\t\tb.trickleTx = 0
\t\t\tb.trickleRx = 0
\t\t\tb.trickleBadHits = 0
\t\t\tb.trickleHealAt = time.Time{}
\t\t\tb.mu.Unlock()

\t\t\tadopted = true
\t\t\t// 立刻打断旧 socket 的阻塞 ReadFrom，促使 ReceiveFunc 优先投递已入队 shadowCh 中的 Type 2
\t\t\t_ = oldConn.SetReadDeadline(time.Now())
\t\t\tcloseWGConnDelayed(oldConn, 3*time.Second, closeCh)
\t\t\tif probeRTT := nowWin.Sub(probeSentAt).Round(time.Millisecond); probeRTT > 0 {
\t\t\t\tb.ewmaHealth.RecordSuccess(probeRTT)
\t\t\t}
\t\t\terrors.WGRoamGen.Add(1)
\t\t\terrors.LogWarning(context.Background(), "[WG-HS-RACE] shadow UDP port won Type2 in ", nowWin.Sub(startAt).Round(time.Millisecond), ", seamless takeover")
\t\t\treturn
\t\t}
\t}
}

func (b *bind) canWave2FreshHandshake(gen uint64) (*wgdevice.Device, bool) {
\tb.mu.Lock()
\tdefer b.mu.Unlock()
\tif b.PacketConn == nil || b.rebinding || b.hsGen != gen || b.hsAckedGen >= gen || b.hasFinalMask {
\t\treturn nil, false
\t}
\tif !wgEnableRebind || b.healDevice == nil || b.hsStreak != 1 || b.hsWaveRetried {
\t\treturn nil, false
\t}
\tif !b.backoffUntil.IsZero() && time.Now().Before(b.backoffUntil) {
\t\treturn nil, false
\t}
\tif !b.lastRebind.IsZero() && time.Since(b.lastRebind) < 4*time.Second {
\t\treturn nil, false
\t}
\tb.hsWaveRetried = true
\treturn b.healDevice, true
}

func (b *bind) adaptiveWGHandshake(gen uint64, pkt []byte, addr net.Addr, startAt time.Time, primaryFirst bool, fromDataHeal bool, hasFinalMask bool, closeCh chan struct{}) {
\tsleepOrStop := func(d time.Duration) bool {
\t\tt := time.NewTimer(d)
\t\tdefer t.Stop()
\t\tselect {
\t\tcase <-closeCh:
\t\t\treturn false
\t\tcase <-t.C:
\t\t\treturn true
\t\t}
\t}

\t// [V5.9.45] 适配 ~210ms 高延迟节点：冷启动 380ms / 数据自愈 280~480ms 再起影子口，避免正常主口 Type 2 即将回达时误触发切口丢包
\t_, ewmaRTT, samples := b.ewmaHealth.Snapshot()
\tif samples == 0 || ewmaRTT <= 0 {
\t\tewmaRTT = 0
\t}
\tshadowWait := 380 * time.Millisecond
\tif fromDataHeal {
\t\tshadowWait = 380 * time.Millisecond
\t\tif ewmaRTT > 0 {
\t\t\tif dyn := ewmaRTT + 180*time.Millisecond; dyn > shadowWait {
\t\t\t\tshadowWait = dyn
\t\t\t}
\t\t}
\t\tif shadowWait > 650*time.Millisecond {
\t\t\tshadowWait = 650 * time.Millisecond
\t\t}
\t} else if primaryFirst {
\t\tshadowWait = 600 * time.Millisecond
\t\tif ewmaRTT > 0 {
\t\t\tif dyn := ewmaRTT + 250*time.Millisecond; dyn > shadowWait {
\t\t\t\tshadowWait = dyn
\t\t\t}
\t\t}
\t\tif shadowWait > 900*time.Millisecond {
\t\t\tshadowWait = 900 * time.Millisecond
\t\t}
\t} else {
\t\tif ewmaRTT > 0 {
\t\t\tif dyn := ewmaRTT + 60*time.Millisecond; dyn > shadowWait {
\t\t\t\tshadowWait = dyn
\t\t\t}
\t\t}
\t\tif shadowWait > 560*time.Millisecond {
\t\t\tshadowWait = 560 * time.Millisecond
\t\t}
\t}
\tif !sleepOrStop(shadowWait) {
\t\treturn
\t}
\tif _, ok := b.isHSActive(gen); !ok {
\t\treturn
\t}
\tif wgEnableRebind && !hasFinalMask {
\t\tgo b.wgShadowProbe(gen, pkt, addr, startAt, closeCh)
\t}

\t// Wave 2：确保影子端口至少保留 1.5~2 倍单程 RTT 窗口，避免 350ms 节点被 Wave2 误打断，同时压低总体故障切换耗时
\trttBudget := 450 * time.Millisecond
\tif ewmaRTT > 0 {
\t\tif dyn := ewmaRTT + 160*time.Millisecond; dyn > rttBudget {
\t\t\trttBudget = dyn
\t\t}
\t}
\tif rttBudget > 700*time.Millisecond {
\t\trttBudget = 700 * time.Millisecond
\t}
\twave2Wait := rttBudget + 250*time.Millisecond
\tif wgEnableRebind && !hasFinalMask {
\t\tif fromDataHeal {
\t\t\twave2Wait = rttBudget + 220*time.Millisecond
\t\t\tif wave2Wait < 700*time.Millisecond {
\t\t\t\twave2Wait = 700 * time.Millisecond
\t\t\t}
\t\t} else {
\t\t\twave2Wait = rttBudget + 250*time.Millisecond
\t\t\tif wave2Wait < 750*time.Millisecond {
\t\t\t\twave2Wait = 750 * time.Millisecond
\t\t\t}
\t\t}
\t}
\tif !sleepOrStop(wave2Wait) {
\t\treturn
\t}
\tif dev, ok := b.canWave2FreshHandshake(gen); ok {
\t\twgdevice.ForceHandshakeAfterBackoff(dev)
\t\treturn
\t}
\tif pc, ok := b.isHSActive(gen); ok {
\t\t_, _ = pc.WriteTo(pkt, addr)
\t}
}

func (b *bind) sendWGPacketBatch(c net.PacketConn, bufs [][]byte, addr net.Addr) error {
	hasFinalMask := false
	if ref := b.connRef.Load(); ref != nil && ref.pc != nil {
		c = ref.pc
		if ref.chained {
			return wgSendUDPBatch(c, bufs, addr)
		}
		hasFinalMask = ref.finalMask
	} else {
		b.mu.Lock()
		if b.PacketConn != nil {
			c = b.PacketConn
		}
		chained := isWGChainedConn(c)
		hasFinalMask = b.hasFinalMask
		b.mu.Unlock()
		if chained {
			return wgSendUDPBatch(c, bufs, addr)
		}
	}
	if wgEnableObfs && !hasFinalMask {
		nowNano := time.Now().UnixNano()
		nextNano := b.nextNoiseAtNano.Load()
		if nextNano == 0 || nowNano >= nextNano {
			b.maybeSendWGNoise(addr)
		}
	}
	return wgSendUDPBatch(c, bufs, addr)
}

func (b *bind) writeWGPacket(c net.PacketConn, p []byte, addr net.Addr) (int, error) {
\thasFinalMask := false
\tif ref := b.connRef.Load(); ref != nil && ref.pc != nil {
\t\tc = ref.pc
\t\tif ref.chained {
\t\t\treturn c.WriteTo(p, addr)
\t\t}
\t\thasFinalMask = ref.finalMask
\t} else {
\t\tb.mu.Lock()
\t\tif b.PacketConn != nil {
\t\t\tc = b.PacketConn
\t\t}
\t\tchained := isWGChainedConn(c)
\t\thasFinalMask = b.hasFinalMask
\t\tb.mu.Unlock()
\t\tif chained {
\t\t\treturn c.WriteTo(p, addr)
\t\t}
\t}
\t// [WG-BIND-V5.9.14] 大多数 Type 4 载荷 (>32B) 直接无锁发送，仅 noise 到期窗口进锁
\tif len(p) > 32 && p[0] == 4 {
\t\tif wgEnableObfs && !hasFinalMask {
\t\t\tnowNano := time.Now().UnixNano()
\t\t\tnextNano := b.nextNoiseAtNano.Load()
\t\t\tif nextNano == 0 || nowNano >= nextNano {
\t\t\t\tb.maybeSendWGNoise(addr)
\t\t\t}
\t\t}
\t\twn, werr := c.WriteTo(p, addr)
\t\tif werr == nil {
\t\t\tb.maybeScheduleSmallDup(p, addr)
\t\t}
\t\treturn wn, werr
\t}
\t// Type 1 握手包（此时 reserved 已由 Send 写入）：无 FinalMask 时主口首包 QUIC+CPS 前置伪装 + 3 波次双口竞速；有 FinalMask 时尊重外层伪装不叠加假包
\tif len(p) == 148 && p[0] == 1 {
\t\tpktCopy := make([]byte, len(p))
\t\tcopy(pktCopy, p)
\t\tnow := time.Now()
\t\tb.mu.Lock()
\t\tb.hsGen++
\t\tmyGen := b.hsGen
\t\t// [V5.9.44] 严禁在此覆盖 b.hsStartAt（波次起算时钟仅由 Send 在 !isWaveInFlight 时重置），防止 Wave 2 每 1.28s 刷新计时导致 hsStreak 永远卡在 1
\t\tb.hsAttemptAt = now
\t\tif b.hsStartAt.IsZero() {
\t\t\tb.hsStartAt = now
\t\t}
\t\tfromDataHeal := !b.lastHealAt.IsZero() && now.Sub(b.lastHealAt) < 2*time.Second && b.hsStreak <= 1
\t\tb.hsFromDataHeal = fromDataHeal
\t\t// [V5.9.48] 闲置超过 35s 的连接可能已过家用 NAT64/IPv6 UDP 映射保活期，不再视为高概率热口延后影子竞速
\t\tlinkHealthy := !b.lastRxAt.IsZero() && now.Sub(b.lastRxAt) < 35*time.Second && !b.hsAfterRebind && !fromDataHeal && b.hsStreak <= 1
\t\thasFinalMask = hasFinalMask || b.hasFinalMask
\t\t// [WG-DUAL-HS-V5.9.56] [V5.9.63] 重型 I1/I2 双包诱饵仅限新端口/未验证端口/彻底失联>=60s 时使用，避免已连通健康端口短暂停顿(15~35s)后日常重握误发大诱饵丢包触发影子换口
\t\tuseCleanHS := b.hsWaveRetried || b.hsStreak >= 2 || fromDataHeal
\t\tneedPreDecoy := wgEnableJunk && !hasFinalMask && !useCleanHS && (b.portFresh || b.lastRxAt.IsZero() || b.payloadRxSinceReb == 0 || now.Sub(b.lastRxAt) >= 60*time.Second)
\t\tb.portFresh = false
\t\t// 握手启动瞬间清零数据面无回包计时，防止竞速期间误撞
\t\tb.txUnacked = 0
\t\tb.firstUnackedAt = time.Time{}
\t\tb.lastTxDataAt = time.Time{}
\t\tb.trickleWinStart = time.Time{}
\t\tb.trickleTx = 0
\t\tb.trickleRx = 0
\t\tb.trickleBadHits = 0
\t\tcloseCh := b.closeCh
\t\tif b.PacketConn != nil {
\t\t\tc = b.PacketConn
\t\t}
\t\tb.mu.Unlock()
\t\tif wgEnableJunk && !hasFinalMask && !useCleanHS && addr != nil {
\t\t\tif needPreDecoy {
\t\t\t\t// [WG-WARP-ANTIBLOCK-V5.9.43] 借鉴 AmneziaWG I1/I2 多包诱饵列：RFC9001 QUIC Initial(1200B+) + QUIC Handshake/0-RTT(非mod16) 打散 148B Type 1 指纹
\t\t\t\t_, _ = c.WriteTo(buildQUICInitialPacket(), addr)
\t\t\t\ttime.Sleep(time.Duration(2+mrand.IntN(3)) * time.Millisecond)
\t\t\t\t_, _ = c.WriteTo(BuildQUICHandshakeCoverPacket(), addr)
\t\t\t\ttime.Sleep(time.Duration(2+mrand.IntN(3)) * time.Millisecond)
\t\t\t} else {
\t\t\t\t// 活跃期正常 120s Rekey 也前置 1 个轻量非 mod16 CPS/QUIC 掩护包，绝不裸发孤立 148B Type 1
\t\t\t\tif cps := BuildWGHandshakeCPSPacket(); len(cps) > 0 {
\t\t\t\t\t_, _ = c.WriteTo(cps, addr)
\t\t\t\t} else {
\t\t\t\t\t_, _ = c.WriteTo(BuildQUICCompactAckPacket(), addr)
\t\t\t\t}
\t\t\t\ttime.Sleep(time.Duration(1+mrand.IntN(2)) * time.Millisecond)
\t\t\t}
\t\t}
\t\tn, err := c.WriteTo(p, addr)
\t\tif err == nil && closeCh != nil {
\t\t\tgo b.adaptiveWGHandshake(myGen, pktCopy, addr, now, linkHealthy, fromDataHeal, hasFinalMask, closeCh)
\t\t}
\t\tif err == nil && (wgEnableObfs || wgEnableJunk) && !hasFinalMask && !useCleanHS && addr != nil {
\t\t\tb.scheduleWGDelayedPacket(time.Duration(1+mrand.IntN(5))*time.Millisecond, addr, closeCh, buildQUICShortPacket)
\t\t}
\t\treturn n, err
\t}

\tif len(p) > 0 && p[0] == 4 {
\t\tb.mu.Lock()
\t\tif b.PacketConn != nil {
\t\t\tc = b.PacketConn
\t\t}
\t\tcloseCh := b.closeCh
\t\tinBackoff := !b.backoffUntil.IsZero() && time.Now().Before(b.backoffUntil)
\t\trecentRebind := (!b.lastRebind.IsZero() && time.Since(b.lastRebind) < 5*time.Second) || (!b.hsStartAt.IsZero() && time.Since(b.hsStartAt) < 5*time.Second)
\t\thasSession := !b.lastRxAt.IsZero()
\t\thasFinalMask = hasFinalMask || b.hasFinalMask
\t\tb.mu.Unlock()
\t\tif wgEnableObfs && len(p) == 32 {
\t\t\tif inBackoff {
\t\t\t\treturn len(p), nil
\t\t\t}
\t\t\tif !hasFinalMask && hasSession && !recentRebind {
\t\t\t\tpktCopy := make([]byte, len(p))
\t\t\t\tcopy(pktCopy, p)
\t\t\t\tjitter := time.Duration(mrand.IntN(121)) * time.Millisecond
\t\t\t\tb.scheduleWGDelayedPacket(jitter, addr, closeCh, func() []byte { return pktCopy })
\t\t\t\tif addr != nil && mrand.IntN(2) == 0 {
\t\t\t\t\tb.scheduleWGDelayedPacket(jitter+time.Duration(3+mrand.IntN(15))*time.Millisecond, addr, closeCh, BuildQUICCompactAckPacket)
\t\t\t\t}
\t\t\t\treturn len(p), nil
\t\t\t}
\t\t}
\t\tif wgEnableObfs && !hasFinalMask {
\t\t\tb.maybeSendWGNoise(addr)
\t\t}
\t\tn, err := c.WriteTo(p, addr)
\t\tif err == nil && wgEnableObfs && !hasFinalMask && len(p) == 32 && recentRebind && addr != nil {
\t\t\tb.scheduleWGDelayedPacket(time.Duration(2+mrand.IntN(8))*time.Millisecond, addr, closeCh, BuildQUICCompactAckPacket)
\t\t}
\t\treturn n, err
\t}
\treturn c.WriteTo(p, addr)
}

func (b *bind) maybeSendWGNoise(addr net.Addr) {
\tif addr == nil {
\t\treturn
\t}
\tnow := time.Now()
\tb.mu.Lock()
\tif !b.backoffUntil.IsZero() && now.Before(b.backoffUntil) {
\t\tb.mu.Unlock()
\t\treturn
\t}
\tif b.nextNoiseDelay == 0 {
\t\tb.lastNoiseAt = now
\t\tb.nextNoiseDelay = time.Duration(3+mrand.IntN(6)) * time.Second
\t\tb.nextNoiseAtNano.Store(now.Add(b.nextNoiseDelay).UnixNano())
\t\tb.mu.Unlock()
\t\treturn
\t}
\tif now.Sub(b.lastNoiseAt) < b.nextNoiseDelay {
\t\tb.nextNoiseAtNano.Store(b.lastNoiseAt.Add(b.nextNoiseDelay).UnixNano())
\t\tb.mu.Unlock()
\t\treturn
\t}
\tb.lastNoiseAt = now
\tb.nextNoiseDelay = time.Duration(5+mrand.IntN(8)) * time.Second
\tb.nextNoiseAtNano.Store(now.Add(b.nextNoiseDelay).UnixNano())
\tc := b.PacketConn
\tcloseCh := b.closeCh
\tb.mu.Unlock()

\tif c != nil {
\t\tb.scheduleWGDelayedPacket(0, addr, closeCh, BuildQUICCompactAckPacket)
\t}
}
'''
                bind_helpers = (
                    bind_helpers.replace("__REBIND__", go_bool(enable_rebind))
                    .replace("__JUNK__", go_bool(enable_junk))
                    .replace("__UDPBUF__", go_bool(enable_udpbuf))
                    .replace("__OBFS__", go_bool(enable_obfs))
                )
                bind_code += bind_helpers
                with open(bind_path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(bind_code)
                print(
                    f"  ✔ [WARP/BindSuite] 已在 {bind_path} 注入 V5.9.14 "
                    "(LockFreeFastPath-WARPShadowFix-RouteWatch-CPSDecoy-EWMA)"
                )

        synced_wg = install_go_dir("proxy_wireguard", wg_dir)
        print(f"  ✔ [WARP/Modules-V5.9.14] 已同步 {len(synced_wg)} 个独立 Go 模块至 {wg_dir}: {synced_wg}")

    # 8.5 保持 wireguard-go 原生 15s 断流重握超时 + 注入 TriggerFastHandshake() + 缩短内层 DNS 超时至 2s (V5.4+)
    if enable_rebind or enable_obfs:
        import shutil
        import subprocess

        wg_local_dir = "_wg_patched"
        timers_path = os.path.join(wg_local_dir, "device", "timers.go")
        stamp_path = os.path.join(wg_local_dir, ".upstream_dir")
        subprocess.run(["go", "mod", "download", "golang.zx2c4.com/wireguard"], check=True)
        wg_mod_dir = subprocess.check_output(
            ["go", "list", "-m", "-f", "{{.Dir}}", "golang.zx2c4.com/wireguard"],
            text=True,
        ).strip()
        prev_dir = ""
        if os.path.exists(stamp_path):
            with open(stamp_path, "r", encoding="utf-8") as sf:
                prev_dir = sf.read().strip()
        is_self = os.path.abspath(wg_mod_dir) == os.path.abspath(wg_local_dir)
        if not os.path.exists(timers_path) or (not is_self and prev_dir != wg_mod_dir):
            if os.path.exists(wg_local_dir):
                shutil.rmtree(wg_local_dir)
            shutil.copytree(wg_mod_dir, wg_local_dir)
            for root, _, files in os.walk(wg_local_dir):
                os.chmod(root, 0o755)
                for fn in files:
                    os.chmod(os.path.join(root, fn), 0o644)
            with open(stamp_path, "w", encoding="utf-8", newline="\n") as sf:
                sf.write(wg_mod_dir + "\n")

        with open(timers_path, "r", encoding="utf-8") as f:
            timers_code = f.read()

        # 强制确保 timers.go 保持原生 15s (KeepaliveTimeout + RekeyTimeout)，彻底杜绝闲置 5.5s 握手风暴
        dirty_nh = re.compile(
            r'peer\.timers\.newHandshake\.Mod\(\s*(?:5|10)\s*\*\s*time\.Second\s*/\*\s*\[WG-FAST-HEAL[^\]]*\]\s*\*/'
        )
        if dirty_nh.search(timers_code):
            timers_code = dirty_nh.sub(
                'peer.timers.newHandshake.Mod(KeepaliveTimeout + RekeyTimeout /* [WG-TIMER-STOCK-15S] */',
                timers_code,
                count=1,
            )
            with open(timers_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(timers_code)
            print(f"  ✔ [WARP/Timers] 已将 {timers_path} 恢复为原生 15s 断流计时 (彻底杜绝闲置握手风暴)")
        else:
            print(f"  ✔ [WARP/Timers] {timers_path} 已保持原生 15s 断流计时 (幂等跳过)")

        # 注入 fast_rekey.go：允许 bind.go 在检测到真实 1.6s 断流或 2.6s 渗漏黑洞时立即触发 wireguard-go 重握
        fast_rekey_path = os.path.join(wg_local_dir, "device", "fast_rekey.go")
        install_go_file("wg_device/fast_rekey.go", fast_rekey_path)
        print(f"  ✔ [WARP/FastRekey] 已同步独立模块 {fast_rekey_path}")

        # Hook device/receive.go after AEAD auth + anti-replay pass
        wg_rcv_path = os.path.join(wg_local_dir, "device", "receive.go")
        if os.path.exists(wg_rcv_path):
            with open(wg_rcv_path, "r", encoding="utf-8") as f:
                wg_rcv_code = f.read()
            wg_rcv_code = normalize_authenticated_rx_hook(wg_rcv_code)
            write_text_transaction({wg_rcv_path: wg_rcv_code})
            print(f"  ✔ [WARP/BoringTunLoss] {wg_rcv_path} 已校验唯一认证后统计调用 (V5.9.10)")

        dev_go_path = os.path.join(wg_local_dir, "device", "device.go")
        if os.path.exists(dev_go_path):
            with open(dev_go_path, "r", encoding="utf-8") as f:
                dev_code = f.read()
            dev_changed = False
            if "SetWGDevice(device)" not in dev_code:
                early_anchor = "\tdevice.net.bind = bind"
                late_anchor = "\treturn device\n}"
                bind_stmt = (
                    "if sb, ok := bind.(interface{ SetWGDevice(*Device) }); ok { // [WG-INSTANCE-HEAL-V5.9.14]\n"
                    "\t\tsb.SetWGDevice(device)\n"
                    "\t}"
                )
                if early_anchor in dev_code:
                    dev_code = dev_code.replace(early_anchor, early_anchor + "\n\t" + bind_stmt, 1)
                    dev_changed = True
                elif late_anchor in dev_code:
                    dev_code = dev_code.replace(late_anchor, "\t" + bind_stmt + "\n" + late_anchor, 1)
                    dev_changed = True
                else:
                    raise RuntimeError(f"❌ [WARP/FastRekey] 未能在 {dev_go_path} 匹配 SetWGDevice 注入锚点")
            if "RegisterFastHealDevice(device)" not in dev_code:
                anchor = "\treturn device\n}"
                if anchor in dev_code:
                    dev_code = dev_code.replace(
                        anchor,
                        "\tRegisterFastHealDevice(device)\n\treturn device\n}",
                        1,
                    )
                    dev_changed = True
            if dev_changed:
                write_text_transaction({dev_go_path: dev_code})
                print(f"  ✔ [WARP/FastRekey] 已在 {dev_go_path} 早期无竞态绑定 SetWGDevice(device) 与实例钩子")
            else:
                print(f"  ✔ [WARP/FastRekey] {dev_go_path} 已包含实例绑定与重握钩子 (幂等跳过)")

        # [WG-AEAD-PAD-V5.9.29] 内层 AEAD 密文随机零填充打散 (TCP 小中包与 UDP<=160B 微包打散，UDP>160B 豁免防 Hysteria2 链式有效载荷膨胀)
        wg_send_path = os.path.join(wg_local_dir, "device", "send.go")
        if os.path.exists(wg_send_path):
            with open(wg_send_path, "r", encoding="utf-8") as f:
                wg_send_code = f.read()
            if "[WG-AEAD-PAD-V5.9.29]" in wg_send_code:
                print(f"  ✔ [WARP/AEADPad] {wg_send_path} 已包含 V5.9.29 内层长度打散 (幂等跳过)")
            else:
                old_pz = "\tvar paddingZeros [PaddingMultiple]byte"
                new_pz = "\tvar paddingZeros [PaddingMultiple * 12]byte // [WG-AEAD-PAD-V5.9.29]"
                old_pad = (
                    "\t\t\t// pad content to multiple of 16\n"
                    "\t\t\tpaddingSize := calculatePaddingSize(len(elem.packet), int(device.tun.mtu.Load()))\n"
                    "\t\t\telem.packet = append(elem.packet, paddingZeros[:paddingSize]...)"
                )
                new_pad = (
                    "\t\t\t// [WG-AEAD-PAD-V5.9.29] 纯 TCP ACK 轻量打散 0~32B，TCP/小UDP(<=160B) 随机补 0~112B；UDP>160B(如链式 Hysteria2) 免额外零填充防开销放大\n"
                    "\t\t\teffMTU := int(device.tun.mtu.Load())\n"
                    "\t\t\tpaddingSize := calculatePaddingSize(len(elem.packet), effMTU)\n"
                    "\t\t\tif len(elem.packet) > 0 && len(elem.packet) <= 640 {\n"
                    "\t\t\t\tver := elem.packet[0] >> 4\n"
                    "\t\t\t\tisLargeUDP := (ver == 4 && len(elem.packet) >= 20 && elem.packet[9] == 17 && len(elem.packet) > 160) ||\n"
                    "\t\t\t\t\t(ver == 6 && len(elem.packet) >= 40 && elem.packet[6] == 17 && len(elem.packet) > 160)\n"
                    "\t\t\t\tif !isLargeUDP {\n"
                    "\t\t\t\t\tisPureAck := false\n"
                    "\t\t\t\t\tif ver == 4 && len(elem.packet) >= 40 && elem.packet[9] == 6 {\n"
                    "\t\t\t\t\t\tihl := int(elem.packet[0]&0x0f) * 4\n"
                    "\t\t\t\t\t\tif ihl >= 20 && len(elem.packet) >= ihl+20 {\n"
                    "\t\t\t\t\t\t\ttcpHL := int(elem.packet[ihl+12]>>4) * 4\n"
                    "\t\t\t\t\t\t\tif tcpHL >= 20 && len(elem.packet) <= ihl+tcpHL && (elem.packet[ihl+13]&0x02) == 0 {\n"
                    "\t\t\t\t\t\t\t\tisPureAck = true\n"
                    "\t\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t} else if ver == 6 && len(elem.packet) >= 60 && elem.packet[6] == 6 {\n"
                    "\t\t\t\t\t\ttcpHL := int(elem.packet[52]>>4) * 4\n"
                    "\t\t\t\t\t\tif tcpHL >= 20 && len(elem.packet) <= 40+tcpHL && (elem.packet[53]&0x02) == 0 {\n"
                    "\t\t\t\t\t\t\tisPureAck = true\n"
                    "\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t}\n"
                    "\t\t\t\t\tz := elem.nonce ^ uint64(time.Now().UnixNano())\n"
                    "\t\t\t\t\tz = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9\n"
                    "\t\t\t\t\tz = (z ^ (z >> 27)) * 0x94d049bb133111eb\n"
                    "\t\t\t\t\tmod := uint64(4) // [V5.9.61] 小TCP/微UDP打散收紧至 0~48B，减少 HTTP/2/TLS 突发冗余字节放大\n"
                    "\t\t\t\t\tif isPureAck {\n"
                    "\t\t\t\t\t\tmod = 3\n"
                    "\t\t\t\t\t}\n"
                    "\t\t\t\t\textra := int((z^(z>>31))%mod) * PaddingMultiple\n"
                    "\t\t\t\t\tmaxCap := cap(elem.packet) - 16\n"
                    "\t\t\t\t\tif effMTU > 0 && effMTU < maxCap {\n"
                    "\t\t\t\t\t\tmaxCap = effMTU\n"
                    "\t\t\t\t\t}\n"
                    "\t\t\t\t\tif len(elem.packet)+paddingSize+extra <= maxCap && paddingSize+extra <= len(paddingZeros) {\n"
                    "\t\t\t\t\t\tpaddingSize += extra\n"
                    "\t\t\t\t\t}\n"
                    "\t\t\t\t}\n"
                    "\t\t\t}\n"
                    "\t\t\telem.packet = append(elem.packet, paddingZeros[:paddingSize]...)"
                )
                if old_pz not in wg_send_code or old_pad not in wg_send_code:
                    raise RuntimeError(f"❌ [WARP/AEADPad] 未能在 {wg_send_path} 匹配 RoutineEncryption 填充锚点")
                wg_send_code = wg_send_code.replace(old_pz, new_pz, 1).replace(old_pad, new_pad, 1)
                with open(wg_send_path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(wg_send_code)
                print(f"  ✔ [WARP/AEADPad] 已为 {wg_send_path} 注入 V5.9.29 内层打散 (纯ACK 0~32B / TCP&微UDP 0~112B / UDP>160B 零冗余)")

        # proxy/wireguard/netstack.go: DNS 单次 1.2s 超时、350ms 备用查询、60s 最小缓存。
        # IPv4 先到后最多等 80ms，IPv6 先到后给 IPv4 280ms 余量；TCP 候选间隔缩至 180ms。
        ns_path = os.path.join(wg_dir, "netstack.go")
        if os.path.exists(ns_path):
            with open(ns_path, "r", encoding="utf-8") as f:
                ns_code = f.read()
            ns_changed = False
            if "[WG-DNS-1200MS]" in ns_code:
                print(f"  ✔ [WARP/NetstackDNS] {ns_path} 已缩短 DNS 超时至 1.2s (幂等跳过)")
            elif "tnet.exchange(ctx, server, q, time.Second*5)" in ns_code:
                ns_code = ns_code.replace(
                    "tnet.exchange(ctx, server, q, time.Second*5)",
                    "tnet.exchange(ctx, server, q, 1200*time.Millisecond /* [WG-DNS-1200MS] */)",
                    1,
                )
                ns_changed = True
                print(f"  ✔ [WARP/NetstackDNS] 已将 {ns_path} 单次 DNS 超时从 5s 缩短至 1.2s")

            if "[WG-NETSTACK-V5.9.14]" in ns_code:
                print(f"  ✔ [WARP/NetstackV5.9.14] {ns_path} 已包含本版 SWR 缓存与拨号策略 (幂等跳过)")
            else:
                if "[WG-NETSTACK-V" in ns_code:
                    raise RuntimeError(f"{ns_path} 包含旧版 Netstack 补丁，请用干净的上游源码重建，避免混合版本")
                ns_replacements = [
                    # 1) Net 结构体增加 Singleflight 去重字段
                    (
                        "\thasV4, hasV6           bool\n\tcache                  cache\n}",
                        "\thasV4, hasV6           bool\n"
                        "\tcache                  cache\n"
                        "\tsfMu                   sync.Mutex\n"
                        "\tsfMap                  map[string]*wgDNSFlight\n"
                        "\tstaleMu                sync.RWMutex\n"
                        "\tstaleMap               map[string]wgDNSStaleEntry\n"
                        "}\n\n"
                        "type wgDNSFlight struct {\n"
                        "\tdone  chan struct{}\n"
                        "\taddrs []string\n"
                        "\terr   error\n"
                        "}\n\n"
                        "type wgDNSStaleEntry struct {\n"
                        "\taddrs     []string\n"
                        "\tstaleAt   time.Time\n"
                        "\texpiresAt time.Time\n"
                        "}\n\n"
                        "func (tnet *Net) lookupStaleCache(host string) (addrs []string, fresh bool, ok bool) {\n"
                        "\tnow := time.Now()\n"
                        "\ttnet.staleMu.RLock()\n"
                        "\tent, found := tnet.staleMap[host]\n"
                        "\ttnet.staleMu.RUnlock()\n"
                        "\tif !found || len(ent.addrs) == 0 {\n"
                        "\t\treturn nil, false, false\n"
                        "\t}\n"
                        "\tif !now.Before(ent.expiresAt) {\n"
                        "\t\ttnet.staleMu.Lock()\n"
                        "\t\tif cur, ok2 := tnet.staleMap[host]; ok2 && !now.Before(cur.expiresAt) {\n"
                        "\t\t\tdelete(tnet.staleMap, host)\n"
                        "\t\t}\n"
                        "\t\ttnet.staleMu.Unlock()\n"
                        "\t\treturn nil, false, false\n"
                        "\t}\n"
                        "\tcp := append([]string(nil), ent.addrs...)\n"
                        "\treturn cp, now.Before(ent.staleAt), true\n"
                        "}\n\n"
                        "func (tnet *Net) saveStaleCache(host string, addrs []string) {\n"
                        "\tif host == \"\" || len(addrs) == 0 {\n"
                        "\t\treturn\n"
                        "\t}\n"
                        "\tnow := time.Now()\n"
                        "\tcp := append([]string(nil), addrs...)\n"
                        "\ttnet.staleMu.Lock()\n"
                        "\tif tnet.staleMap == nil {\n"
                        "\t\ttnet.staleMap = make(map[string]wgDNSStaleEntry)\n"
                        "\t}\n"
                        "\tif len(tnet.staleMap) >= 512 {\n"
                        "\t\tfor k, v := range tnet.staleMap {\n"
                        "\t\t\tif !now.Before(v.expiresAt) {\n"
                        "\t\t\t\tdelete(tnet.staleMap, k)\n"
                        "\t\t\t}\n"
                        "\t\t}\n"
                        "\t\tif len(tnet.staleMap) >= 512 {\n"
                        "\t\t\tremoved := 0\n"
                        "\t\t\tfor k := range tnet.staleMap {\n"
                        "\t\t\t\tdelete(tnet.staleMap, k)\n"
                        "\t\t\t\tremoved++\n"
                        "\t\t\t\tif removed >= 64 {\n"
                        "\t\t\t\t\tbreak\n"
                        "\t\t\t\t}\n"
                        "\t\t\t}\n"
                        "\t\t}\n"
                        "\t}\n"
                        "\ttnet.staleMap[host] = wgDNSStaleEntry{addrs: cp, staleAt: now.Add(120 * time.Second), expiresAt: now.Add(10 * time.Minute)}\n"
                        "\ttnet.staleMu.Unlock()\n"
                        "}",
                    ),
                    # 2) tryOneName 增加 350ms DNS 对冲补查 (正常 ~211ms 零多余包，丢包 350ms 并发补查备用服务器)
                    (
                        "\tfor i := 0; i < 2; i++ {\n"
                        "\t\tfor _, server := range tnet.dnsServers {\n"
                        "\t\t\tp, h, err := tnet.exchange(ctx, server, q, 1200*time.Millisecond /* [WG-DNS-1200MS] */)",
                        "\tusable := make([]netip.Addr, 0, len(tnet.dnsServers))\n"
                        "\tfor _, srv := range tnet.dnsServers {\n"
                        "\t\tif (srv.Is4() && tnet.hasV4) || (srv.Is6() && tnet.hasV6) {\n"
                        "\t\t\tusable = append(usable, srv)\n"
                        "\t\t}\n"
                        "\t}\n"
                        "\tif len(usable) == 0 {\n"
                        "\t\tusable = tnet.dnsServers\n"
                        "\t}\n"
                        "\t// [WG-NETSTACK-V5.9.14] [V5.9.59] 450ms 对冲补查 + 1800ms 单次超时：适配 236~378ms RTT 节点避免 280ms 误触发双发与 1.48s 早产 DNS 超时\n"
                        "\tfallbackServers := usable\n"
                        "\tif len(usable) >= 1 {\n"
                        "\t\ttype hedgeRes struct {\n"
                        "\t\t\tp   dnsmessage.Parser\n"
                        "\t\t\th   dnsmessage.Header\n"
                        "\t\t\tsrv string\n"
                        "\t\t\terr error\n"
                        "\t\t}\n"
                        "\t\tvar hedgeErr error\n"
                        "\t\thCtx, hCancel := context.WithCancel(ctx)\n"
                        "\t\thCh := make(chan hedgeRes, 2)\n"
                        "\t\tlaunch := func(srv netip.Addr) {\n"
                        "\t\t\tgo func() {\n"
                        "\t\t\t\tp, h, e := tnet.exchange(hCtx, srv, q, 1800*time.Millisecond)\n"
                        "\t\t\t\thCh <- hedgeRes{p: p, h: h, srv: srv.String(), err: e}\n"
                        "\t\t\t}()\n"
                        "\t\t}\n"
                        "\t\thedgeSrv := usable[0]\n"
                        "\t\tif len(usable) >= 2 {\n"
                        "\t\t\thedgeSrv = usable[1]\n"
                        "\t\t}\n"
                        "\t\tlaunch(usable[0])\n"
                        "\t\tpending := 1\n"
                        "\t\thedged := false\n"
                        "\t\thTimer := time.NewTimer(450 * time.Millisecond)\n"
                        "\t\tfor pending > 0 {\n"
                        "\t\t\tvar hr hedgeRes\n"
                        "\t\t\tif !hedged {\n"
                        "\t\t\t\tselect {\n"
                        "\t\t\t\tcase hr = <-hCh:\n"
                        "\t\t\t\t\tpending--\n"
                        "\t\t\t\tcase <-hTimer.C:\n"
                        "\t\t\t\t\thedged = true\n"
                        "\t\t\t\t\tlaunch(hedgeSrv)\n"
                        "\t\t\t\t\tpending++\n"
                        "\t\t\t\t\tcontinue\n"
                        "\t\t\t\t}\n"
                        "\t\t\t} else {\n"
                        "\t\t\t\thr = <-hCh\n"
                        "\t\t\t\tpending--\n"
                        "\t\t\t}\n"
                        "\t\t\tif hr.err == nil {\n"
                        "\t\t\t\tif cerr := checkHeader(&hr.p, hr.h); cerr == nil {\n"
                        "\t\t\t\t\tif serr := skipToAnswer(&hr.p, qtype); serr == nil {\n"
                        "\t\t\t\t\t\thTimer.Stop()\n"
                        "\t\t\t\t\t\thCancel()\n"
                        "\t\t\t\t\t\treturn hr.p, hr.srv, nil\n"
                        "\t\t\t\t\t} else if serr == errNoSuchHost {\n"
                        "\t\t\t\t\t\thTimer.Stop()\n"
                        "\t\t\t\t\t\thCancel()\n"
                        "\t\t\t\t\t\treturn hr.p, hr.srv, &net.DNSError{Err: serr.Error(), Name: name, Server: hr.srv, IsNotFound: true}\n"
                        "\t\t\t\t\t} else if hedgeErr == nil {\n"
                        "\t\t\t\t\t\thedgeErr = &net.DNSError{Err: serr.Error(), Name: name, Server: hr.srv}\n"
                        "\t\t\t\t\t}\n"
                        "\t\t\t\t} else if cerr == errNoSuchHost {\n"
                        "\t\t\t\t\thTimer.Stop()\n"
                        "\t\t\t\t\thCancel()\n"
                        "\t\t\t\t\treturn hr.p, hr.srv, &net.DNSError{Err: cerr.Error(), Name: name, Server: hr.srv, IsNotFound: true}\n"
                        "\t\t\t\t} else if hedgeErr == nil {\n"
                        "\t\t\t\t\thedgeErr = &net.DNSError{Err: cerr.Error(), Name: name, Server: hr.srv}\n"
                        "\t\t\t\t}\n"
                        "\t\t\t} else if hedgeErr == nil {\n"
                        "\t\t\t\thedgeErr = &net.DNSError{Err: hr.err.Error(), Name: name, Server: hr.srv}\n"
                        "\t\t\t}\n"
                        "\t\t\tif !hedged && ctx.Err() == nil {\n"
                        "\t\t\t\thedged = true\n"
                        "\t\t\t\thTimer.Stop()\n"
                        "\t\t\t\tlaunch(hedgeSrv)\n"
                        "\t\t\t\tpending++\n"
                        "\t\t\t}\n"
                        "\t\t}\n"
                        "\t\thTimer.Stop()\n"
                        "\t\thCancel()\n"
                        "\t\tif lastErr == nil {\n"
                        "\t\t\tlastErr = hedgeErr\n"
                        "\t\t}\n"
                        "\t\tif len(usable) >= 2 {\n"
                        "\t\t\tfallbackServers = usable[2:]\n"
                        "\t\t} else {\n"
                        "\t\t\tfallbackServers = nil\n"
                        "\t\t}\n"
                        "\t}\n"
                        "\tfor i := 0; i < 1 && ctx.Err() == nil && len(fallbackServers) > 0; i++ {\n"
                        "\t\tfor _, server := range fallbackServers {\n"
                        "\t\t\tp, h, err := tnet.exchange(ctx, server, q, 1800*time.Millisecond /* [WG-DNS-1800MS] */)",
                    ),
                    # 3) LookupContextHost 入口增加 Singleflight 去重 (同毫秒并发请求共享 1 次查询)
                    (
                        "\tif !isDomainName(host) {\n"
                        "\t\treturn nil, &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}\n"
                        "\t}",
                        "\tif !isDomainName(host) {\n"
                        "\t\treturn nil, &net.DNSError{Err: errNoSuchHost.Error(), Name: host, IsNotFound: true}\n"
                        "\t}\n"
                        "\tif cached, fresh, hit := tnet.lookupStaleCache(host); hit {\n"
                        "\t\tif !fresh {\n"
                        "\t\t\ttnet.sfMu.Lock()\n"
                        "\t\t\tif _, inFlight := tnet.sfMap[host]; !inFlight {\n"
                        "\t\t\t\tbgF := &wgDNSFlight{done: make(chan struct{})}\n"
                        "\t\t\t\tif tnet.sfMap == nil {\n"
                        "\t\t\t\t\ttnet.sfMap = make(map[string]*wgDNSFlight)\n"
                        "\t\t\t\t}\n"
                        "\t\t\t\ttnet.sfMap[host] = bgF\n"
                        "\t\t\t\ttnet.sfMu.Unlock()\n"
                        "\t\t\t\tgo func(bgHost string, fl *wgDNSFlight) {\n"
                        "\t\t\t\t\tlCtx, lCancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)\n"
                        "\t\t\t\t\taddrs, err := tnet.lookupHostInner(lCtx, bgHost)\n"
                        "\t\t\t\t\tlCancel()\n"
                        "\t\t\t\t\tif err == nil && len(addrs) > 0 {\n"
                        "\t\t\t\t\t\ttnet.saveStaleCache(bgHost, addrs)\n"
                        "\t\t\t\t\t}\n"
                        "\t\t\t\t\tfl.addrs, fl.err = addrs, err\n"
                        "\t\t\t\t\ttnet.sfMu.Lock()\n"
                        "\t\t\t\t\tif tnet.sfMap[bgHost] == fl {\n"
                        "\t\t\t\t\t\tdelete(tnet.sfMap, bgHost)\n"
                        "\t\t\t\t\t}\n"
                        "\t\t\t\t\ttnet.sfMu.Unlock()\n"
                        "\t\t\t\t\tclose(fl.done)\n"
                        "\t\t\t\t}(host, bgF)\n"
                        "\t\t\t} else {\n"
                        "\t\t\t\ttnet.sfMu.Unlock()\n"
                        "\t\t\t}\n"
                        "\t\t}\n"
                        "\t\treturn cached, nil\n"
                        "\t}\n"
                        "\ttnet.sfMu.Lock()\n"
                        "\tif f, ok := tnet.sfMap[host]; ok {\n"
                        "\t\ttnet.sfMu.Unlock()\n"
                        "\t\tselect {\n"
                        "\t\tcase <-f.done:\n"
                        "\t\t\treturn f.addrs, f.err\n"
                        "\t\tcase <-ctx.Done():\n"
                        "\t\t\treturn nil, ctx.Err()\n"
                        "\t\t}\n"
                        "\t}\n"
                        "\tf := &wgDNSFlight{done: make(chan struct{})}\n"
                        "\tif tnet.sfMap == nil {\n"
                        "\t\ttnet.sfMap = make(map[string]*wgDNSFlight)\n"
                        "\t}\n"
                        "\ttnet.sfMap[host] = f\n"
                        "\ttnet.sfMu.Unlock()\n"
                        "\tgo func(flightCtx context.Context) {\n"
                        "\t\tlookupCtx, lookupCancel := context.WithTimeout(flightCtx, 3500*time.Millisecond)\n"
                        "\t\taddrs, err := tnet.lookupHostInner(lookupCtx, host)\n"
                        "\t\tlookupCancel()\n"
                        "\t\tif err == nil && len(addrs) > 0 {\n"
                        "\t\t\ttnet.saveStaleCache(host, addrs)\n"
                        "\t\t}\n"
                        "\t\tf.addrs, f.err = addrs, err\n"
                        "\t\ttnet.sfMu.Lock()\n"
                        "\t\tif tnet.sfMap[host] == f {\n"
                        "\t\t\tdelete(tnet.sfMap, host)\n"
                        "\t\t}\n"
                        "\t\ttnet.sfMu.Unlock()\n"
                        "\t\tclose(f.done)\n"
                        "\t}(context.WithoutCancel(ctx))\n"
                        "\tselect {\n"
                        "\tcase <-f.done:\n"
                        "\t\treturn f.addrs, f.err\n"
                        "\tcase <-ctx.Done():\n"
                        "\t\treturn nil, ctx.Err()\n"
                        "\t}\n"
                        "}\n\n"
                        "func (tnet *Net) lookupHostInner(ctx context.Context, host string) ([]string, error) {",
                    ),
                    # 4) 保留原双栈收集余量，避免只有 IPv6 先返回时过早放弃 IPv4。
                    (
                        "\tlane := make(chan result, lanes)\n"
                        "\tvar lastErr error\n"
                        "\tif tnet.hasV4 {\n"
                        "\t\tgo func() {\n"
                        '\t\t\tp, server, err := tnet.tryOneName(ctx, host+".", dnsmessage.TypeA)\n'
                        "\t\t\tlane <- result{p, server, err}\n"
                        "\t\t}()\n"
                        "\t}\n"
                        "\tif tnet.hasV6 {\n"
                        "\t\tgo func() {\n"
                        '\t\t\tp, server, err := tnet.tryOneName(ctx, host+".", dnsmessage.TypeAAAA)\n'
                        "\t\t\tlane <- result{p, server, err}\n"
                        "\t\t}()\n"
                        "\t}\n"
                        "\tttl := uint32(300)\n"
                        "\tfor l := 0; l < lanes; l++ {\n"
                        "\t\tresult := <-lane",
                        "\tlane := make(chan result, lanes)\n"
                        "\tqCtx, qCancel := context.WithCancel(ctx)\n"
                        "\tdefer qCancel()\n"
                        "\tvar lastErr error\n"
                        "\tif tnet.hasV4 {\n"
                        "\t\tgo func() {\n"
                        '\t\t\tp, server, err := tnet.tryOneName(qCtx, host+".", dnsmessage.TypeA)\n'
                        "\t\t\tlane <- result{p, server, err}\n"
                        "\t\t}()\n"
                        "\t}\n"
                        "\tif tnet.hasV6 {\n"
                        "\t\tgo func() {\n"
                        '\t\t\tp, server, err := tnet.tryOneName(qCtx, host+".", dnsmessage.TypeAAAA)\n'
                        "\t\t\tlane <- result{p, server, err}\n"
                        "\t\t}()\n"
                        "\t}\n"
                        "\tttl := uint32(300)\n"
                        "collectLoop:\n"
                        "\tfor l := 0; l < lanes; l++ {\n"
                        "\t\tvar r result\n"
                        "\t\tif l > 0 && len(addrsV4)+len(addrsV6) > 0 {\n"
                        "\t\t\twaitDur := 35 * time.Millisecond\n"
                        "\t\t\tif len(addrsV4) == 0 {\n"
                        "\t\t\t\twaitDur = 45 * time.Millisecond /* [WG-DNS-FAST-V5.9.37] 缩短单向等待，遵循 RFC 8305 避免拖慢仅纯 v6/v4 网页响应 */\n"
                        "\t\t\t}\n"
                        "\t\t\ttimer := time.NewTimer(waitDur)\n"
                        "\t\t\tselect {\n"
                        "\t\t\tcase r = <-lane:\n"
                        "\t\t\t\ttimer.Stop()\n"
                        "\t\t\tcase <-timer.C:\n"
                        "\t\t\t\tqCancel()\n"
                        "\t\t\t\tbreak collectLoop\n"
                        "\t\t\t}\n"
                        "\t\t} else {\n"
                        "\t\t\tr = <-lane\n"
                        "\t\t}\n"
                        "\t\tresult := r",
                    ),
                    # 5) IPv4 优先交错排序 ([v4_0, v6_0, v4_1, v6_1...])
                    (
                        "\tvar addrs []netip.Addr\n"
                        "\tif tnet.hasV6 {\n"
                        "\t\taddrs = append(addrsV6, addrsV4...)\n"
                        "\t} else {\n"
                        "\t\taddrs = append(addrsV4, addrsV6...)\n"
                        "\t}",
                        "\taddrs := make([]netip.Addr, 0, len(addrsV4)+len(addrsV6))\n"
                        "\tfor idx := 0; idx < len(addrsV4) || idx < len(addrsV6); idx++ {\n"
                        "\t\tif idx < len(addrsV4) {\n"
                        "\t\t\taddrs = append(addrs, addrsV4[idx])\n"
                        "\t\t}\n"
                        "\t\tif idx < len(addrsV6) {\n"
                        "\t\t\taddrs = append(addrs, addrsV6[idx])\n"
                        "\t\t}\n"
                        "\t}",
                    ),
                    # 6) 60s 最小内存 DNS 缓存 (兼顾 211ms 高延迟命中率与 CDN 节点新鲜度)
                    (
                        "\ttnet.cache.Cache(host, saddrs, ttl)",
                        "\tif ttl < 60 {\n"
                        "\t\tttl = 60\n"
                        "\t}\n"
                        "\tcacheTTL := ttl\n"
                        "\tif cacheTTL > 180 {\n"
                        "\t\tcacheTTL = 180\n"
                        "\t}\n"
                        "\ttnet.cache.Cache(host, saddrs, cacheTTL)\n"
                        "\ttnet.saveStaleCache(host, saddrs)",
                    ),
                    # 7) DialContext TCP 并发竞速：220ms 启动下一候选，最多同时四条，失败即补位，直接返回原生 net.Conn（V5.9.54 回退包装与 90ms 激进发包）。
                    (
                        "\tvar firstErr error\n"
                        "\tfor i, addr := range addrs {",
                        "\tif matches[1] == \"tcp\" && len(addrs) == 1 {\n"
                        "\t\tc, err := tnet.DialContextTCPAddrPort(ctx, addrs[0])\n"
                        "\t\tif err != nil {\n"
                        "\t\t\treturn nil, err\n"
                        "\t\t}\n"
                        "\t\treturn c, nil\n"
                        "\t}\n"
                        "\tif matches[1] == \"tcp\" && len(addrs) > 1 {\n"
                        "\t\tconst maxConc = 4\n"
                        "\t\ttype dialRes struct {\n"
                        "\t\t\tc   net.Conn\n"
                        "\t\t\terr error\n"
                        "\t\t\tidx int\n"
                        "\t\t}\n"
                        "\t\traceCtx, raceCancel := context.WithCancel(ctx)\n"
                        "\t\tdefer raceCancel()\n"
                        "\t\tdoneCh := make(chan struct{})\n"
                        "\t\tdefer close(doneCh)\n"
                        "\t\tresCh := make(chan dialRes)\n"
                        "\t\tmapCtxErr := func(err error) error {\n"
                        "\t\t\tif err == context.Canceled {\n"
                        "\t\t\t\terr = errCanceled\n"
                        "\t\t\t} else if err == context.DeadlineExceeded {\n"
                        "\t\t\t\terr = errTimeout\n"
                        "\t\t\t}\n"
                        "\t\t\treturn &net.OpError{Op: \"dial\", Err: err}\n"
                        "\t\t}\n"
                        "\t\tpromoteWin := func(winIdx int) {\n"
                        "\t\t\tif winIdx <= 0 || winIdx >= len(addrs) {\n"
                        "\t\t\t\treturn\n"
                        "\t\t\t}\n"
                        "\t\t\tpromoted := make([]string, 0, len(addrs)+4)\n"
                        "\t\t\tseen := make(map[string]struct{}, len(addrs)+4)\n"
                        "\t\t\twinIP := addrs[winIdx].Addr().String()\n"
                        "\t\t\tpromoted = append(promoted, winIP)\n"
                        "\t\t\tseen[winIP] = struct{}{}\n"
                        "\t\t\tfor j, ap := range addrs {\n"
                        "\t\t\t\tif j == winIdx {\n"
                        "\t\t\t\t\tcontinue\n"
                        "\t\t\t\t}\n"
                        "\t\t\t\ts := ap.Addr().String()\n"
                        "\t\t\t\tif _, ok := seen[s]; !ok {\n"
                        "\t\t\t\t\tpromoted = append(promoted, s)\n"
                        "\t\t\t\t\tseen[s] = struct{}{}\n"
                        "\t\t\t\t}\n"
                        "\t\t\t}\n"
                        "\t\t\tif !acceptV4 || !acceptV6 {\n"
                        "\t\t\t\tif prev, _, hit := tnet.lookupStaleCache(host); hit {\n"
                        "\t\t\t\t\tfor _, s := range prev {\n"
                        "\t\t\t\t\t\tif _, ok := seen[s]; !ok {\n"
                        "\t\t\t\t\t\t\tpromoted = append(promoted, s)\n"
                        "\t\t\t\t\t\t\tseen[s] = struct{}{}\n"
                        "\t\t\t\t\t\t}\n"
                        "\t\t\t\t\t}\n"
                        "\t\t\t\t}\n"
                        "\t\t\t}\n"
                        "\t\t\ttnet.cache.Cache(host, promoted, 180)\n"
                        "\t\t\ttnet.saveStaleCache(host, promoted)\n"
                        "\t\t}\n"
                        "\t\tinFlight := 0\n"
                        "\t\tnextIdx := 0\n"
                        "\t\tstartDial := func(targetIdx int) {\n"
                        "\t\t\ttarget := addrs[targetIdx]\n"
                        "\t\t\tinFlight++\n"
                        "\t\t\tgo func() {\n"
                        "\t\t\t\tc, err := tnet.DialContextTCPAddrPort(raceCtx, target)\n"
                        "\t\t\t\tif err == nil {\n"
                        "\t\t\t\t\t// 无缓冲同步交接：先交给主协调者，主协调者收到后再 cancel；交接失败则本协程立即关闭连接\n"
                        "\t\t\t\t\tselect {\n"
                        "\t\t\t\t\tcase resCh <- dialRes{c: c, idx: targetIdx}:\n"
                        "\t\t\t\t\tcase <-doneCh:\n"
                        "\t\t\t\t\t\t_ = c.Close()\n"
                        "\t\t\t\t\t}\n"
                        "\t\t\t\t\treturn\n"
                        "\t\t\t\t}\n"
                        "\t\t\t\tselect {\n"
                        "\t\t\t\tcase resCh <- dialRes{err: err, idx: targetIdx}:\n"
                        "\t\t\t\tcase <-doneCh:\n"
                        "\t\t\t\t}\n"
                        "\t\t\t}()\n"
                        "\t\t}\n"
                        "\t\tstartDial(0)\n"
                        "\t\tnextIdx = 1\n"
                        "\t\tstagger := time.NewTimer(220 * time.Millisecond)\n"
                        "\t\tstaggerActive := true\n"
                        "\t\tstopStagger := func() {\n"
                        "\t\t\tif staggerActive {\n"
                        "\t\t\t\tif !stagger.Stop() {\n"
                        "\t\t\t\t\tselect {\n"
                        "\t\t\t\t\tcase <-stagger.C:\n"
                        "\t\t\t\t\tdefault:\n"
                        "\t\t\t\t\t}\n"
                        "\t\t\t\t}\n"
                        "\t\t\t\tstaggerActive = false\n"
                        "\t\t\t}\n"
                        "\t\t}\n"
                        "\t\tresetStagger := func() {\n"
                        "\t\t\tstopStagger()\n"
                        "\t\t\tstagger.Reset(220 * time.Millisecond)\n"
                        "\t\t\tstaggerActive = true\n"
                        "\t\t}\n"
                        "\t\tdefer stopStagger()\n"
                        "\t\tvar heErr error\n"
                        "\t\tfor inFlight > 0 {\n"
                        "\t\t\tvar staggerC <-chan time.Time\n"
                        "\t\t\tif staggerActive && nextIdx < len(addrs) && inFlight < maxConc {\n"
                        "\t\t\t\tstaggerC = stagger.C\n"
                        "\t\t\t}\n"
                        "\t\t\tselect {\n"
                        "\t\t\tcase r := <-resCh:\n"
                        "\t\t\t\tinFlight--\n"
                        "\t\t\t\tif r.c != nil {\n"
                        "\t\t\t\t\tpromoteWin(r.idx)\n"
                        "\t\t\t\t\treturn r.c, nil\n"
                        "\t\t\t\t}\n"
                        "\t\t\t\tif heErr == nil {\n"
                        "\t\t\t\t\theErr = r.err\n"
                        "\t\t\t\t}\n"
                        "\t\t\t\tif ctx.Err() != nil {\n"
                        "\t\t\t\t\treturn nil, mapCtxErr(ctx.Err())\n"
                        "\t\t\t\t}\n"
                        "\t\t\t\tif nextIdx < len(addrs) && inFlight < maxConc {\n"
                        "\t\t\t\t\tstartDial(nextIdx)\n"
                        "\t\t\t\t\tnextIdx++\n"
                        "\t\t\t\t\tif nextIdx < len(addrs) && inFlight < maxConc {\n"
                        "\t\t\t\t\t\tresetStagger()\n"
                        "\t\t\t\t\t} else {\n"
                        "\t\t\t\t\t\tstopStagger()\n"
                        "\t\t\t\t\t}\n"
                        "\t\t\t\t}\n"
                        "\t\t\tcase <-staggerC:\n"
                        "\t\t\t\tstaggerActive = false\n"
                        "\t\t\t\tif ctx.Err() != nil {\n"
                        "\t\t\t\t\treturn nil, mapCtxErr(ctx.Err())\n"
                        "\t\t\t\t}\n"
                        "\t\t\t\tif nextIdx < len(addrs) && inFlight < maxConc {\n"
                        "\t\t\t\t\tstartDial(nextIdx)\n"
                        "\t\t\t\t\tnextIdx++\n"
                        "\t\t\t\t\tif nextIdx < len(addrs) && inFlight < maxConc {\n"
                        "\t\t\t\t\t\tresetStagger()\n"
                        "\t\t\t\t\t}\n"
                        "\t\t\t\t}\n"
                        "\t\t\tcase <-ctx.Done():\n"
                        "\t\t\t\treturn nil, mapCtxErr(ctx.Err())\n"
                        "\t\t\t}\n"
                        "\t\t}\n"
                        "\t\tif heErr == nil {\n"
                        "\t\t\theErr = &net.OpError{Op: \"dial\", Err: errMissingAddress}\n"
                        "\t\t}\n"
                        "\t\treturn nil, heErr\n"
                        "\t}\n"
                        "\tvar firstErr error\n"
                        "\tfor i, addr := range addrs {",
                    ),
                ]
                if all(old in ns_code for old, _ in ns_replacements):
                    for old, new in ns_replacements:
                        ns_code = ns_code.replace(old, new, 1)
                    ns_changed = True
                    print(f"  ✔ [WARP/NetstackV5.9.14] 已为 {ns_path} 注入 Singleflight + SWR 缓存 + DNS 对冲去重 + 80/280ms 双栈收集 + 220ms Happy Eyeballs")
                else:
                    missing = [idx for idx, (old, _) in enumerate(ns_replacements, 1) if old not in ns_code]
                    raise RuntimeError(f"[WARP/NetstackV583] {ns_path} 锚点 {missing} 未匹配，停止构建")

            budget_code = add_wg_dial_budget(ns_code)
            ns_changed = ns_changed or budget_code != ns_code
            ns_code = budget_code

            dns_code = fix_wg_dns_context_errors(ns_code)
            ns_changed = ns_changed or dns_code != ns_code
            ns_code = dns_code

            if "[WG-TUNQ-PRIO-V5.9.32]" in ns_code:
                print(f"  ✔ [WARP/NetstackQ] {ns_path} 已包含 V5.9.32 64包批读+低膨胀零乱序双优先级出口队列 (幂等跳过)")
            else:
                q_repls = [
                    (
                        "const netTunQueue = 1024",
                        "const netTunQueue = 2048 // [WG-TUNQ-PRIO-V5.9.34] 扩容至 2048 防高BDP突发写阻塞 + 64包批读 + 高优独立队列零卡顿",
                    ),
                    (
                        "\tpackets   chan *buf.Buffer\n",
                        "\tpriPackets chan *buf.Buffer\n\tpackets    chan *buf.Buffer\n",
                    ),
                    (
                        "\t\tpackets: make(chan *buf.Buffer, netTunQueue),\n",
                        "\t\tpriPackets: make(chan *buf.Buffer, 256),\n\t\tpackets:    make(chan *buf.Buffer, netTunQueue),\n",
                    ),
                    (
                        "func (tun *netTun) BatchSize() int {\n"
                        "\treturn 1\n"
                        "}",
                        "func (tun *netTun) BatchSize() int {\n"
                        "\treturn 64 // [WG-BATCH-V5.9.31] 启用 64 包批量加密送往 bind.Send\n"
                        "}",
                    ),
                    (
                        "func (tun *netTun) Read(buf [][]byte, sizes []int, offset int) (int, error) {\n"
                        "\tselect {\n"
                        "\tcase packet := <-tun.packets:\n"
                        "\t\tsizes[0] = copy(buf[0][offset:], packet.Bytes())\n"
                        "\t\tpacket.Release()\n"
                        "\t\treturn 1, nil\n"
                        "\tcase <-tun.closed:\n"
                        "\t\treturn 0, os.ErrClosed\n"
                        "\t}\n"
                        "}",
                        "func (tun *netTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {\n"
                        "\t// [WG-TUNQ-PRIO-V5.9.32] [WG-ACK-FILTER-V5.9.58] 64包批读 + DNS(53)/ICMP/TCP控优先(FQ-CoDel公平配额16防饿死载荷) + 窗口跃迁安全CAKE纯ACK去重 + 普通UDP严格FIFO\n"
                        "\tif len(bufs) == 0 {\n"
                        "\t\treturn 0, nil\n"
                        "\t}\n"
                        "\tvar first *buf.Buffer\n"
                        "\tpriTaken := 0\n"
                        "\tselect {\n"
                        "\tcase first = <-tun.priPackets:\n"
                        "\t\tpriTaken = 1\n"
                        "\tdefault:\n"
                        "\t\tselect {\n"
                        "\t\tcase first = <-tun.priPackets:\n"
                        "\t\t\tpriTaken = 1\n"
                        "\t\tcase first = <-tun.packets:\n"
                        "\t\tcase <-tun.closed:\n"
                        "\t\t\treturn 0, os.ErrClosed\n"
                        "\t\t}\n"
                        "\t}\n"
                        "\tsizes[0] = copy(bufs[0][offset:], first.Bytes())\n"
                        "\tfirst.Release()\n"
                        "\tn := 1\n"
                        "\tfor n < len(bufs) {\n"
                        "\t\tvar next *buf.Buffer\n"
                        "\t\tif priTaken < 16 {\n"
                        "\t\t\tselect {\n"
                        "\t\t\tcase next = <-tun.priPackets:\n"
                        "\t\t\t\tpriTaken++\n"
                        "\t\t\tdefault:\n"
                        "\t\t\t}\n"
                        "\t\t}\n"
                        "\t\tif next == nil {\n"
                        "\t\t\tselect {\n"
                        "\t\t\tcase next = <-tun.packets:\n"
                        "\t\t\tdefault:\n"
                        "\t\t\t\tselect {\n"
                        "\t\t\t\tcase next = <-tun.priPackets:\n"
                        "\t\t\t\t\tpriTaken++\n"
                        "\t\t\t\tdefault:\n"
                        "\t\t\t\t\treturn wgCompactRedundantTCPACKs(bufs, sizes, offset, n), nil\n"
                        "\t\t\t\t}\n"
                        "\t\t\t}\n"
                        "\t\t}\n"
                        "\t\tsizes[n] = copy(bufs[n][offset:], next.Bytes())\n"
                        "\t\tnext.Release()\n"
                        "\t\tn++\n"
                        "\t}\n"
                        "\treturn wgCompactRedundantTCPACKs(bufs, sizes, offset, n), nil\n"
                        "}",
                    ),
                    (
                        "\tselect {\n"
                        "\tcase tun.packets <- packet:\n"
                        "\t\treturn nil\n"
                        "\tcase <-tun.closed:\n"
                        "\t\tpacket.Release()\n"
                        "\t\treturn os.ErrClosed\n"
                        "\t}",
                        "\t// 仅对 DNS(UDP:53)/ICMP 小包或无载荷非 FIN/RST TCP 控制包走高优队列；严禁将普通 QUIC/UDP(如 Hysteria2) 小包插队导致同流乱序丢包\n"
                        "\tisPri := false\n"
                        "\tif len(header) >= 20 {\n"
                        "\t\tver := header[0] >> 4\n"
                        "\t\tif ver == 4 {\n"
                        "\t\t\tproto := header[9]\n"
                        "\t\t\tihl := int(header[0]&0x0f) * 4\n"
                        "\t\t\tif proto == 6 && len(payload) == 0 {\n"
                        "\t\t\t\tif ihl >= 20 && len(header) >= ihl+14 && (header[ihl+13]&0x05) == 0 {\n"
                        "\t\t\t\t\tisPri = true\n"
                        "\t\t\t\t}\n"
                        "\t\t\t} else if proto == 17 && ihl >= 20 && len(header) >= ihl+4 {\n"
                        "\t\t\t\tsp := int(header[ihl])<<8 | int(header[ihl+1])\n"
                        "\t\t\t\tdp := int(header[ihl+2])<<8 | int(header[ihl+3])\n"
                        "\t\t\t\tif sp == 53 || dp == 53 {\n"
                        "\t\t\t\t\tisPri = true\n"
                        "\t\t\t\t}\n"
                        "\t\t\t} else if proto == 1 && len(header)+len(payload) <= 256 {\n"
                        "\t\t\t\tisPri = true\n"
                        "\t\t\t}\n"
                        "\t\t} else if ver == 6 && len(header) >= 40 {\n"
                        "\t\t\tproto := header[6]\n"
                        "\t\t\tif proto == 6 && len(payload) == 0 {\n"
                        "\t\t\t\tif len(header) >= 54 && (header[53]&0x05) == 0 {\n"
                        "\t\t\t\t\tisPri = true\n"
                        "\t\t\t\t}\n"
                        "\t\t\t} else if proto == 17 && len(header) >= 44 {\n"
                        "\t\t\t\tsp := int(header[40])<<8 | int(header[41])\n"
                        "\t\t\t\tdp := int(header[42])<<8 | int(header[43])\n"
                        "\t\t\t\tif sp == 53 || dp == 53 {\n"
                        "\t\t\t\t\tisPri = true\n"
                        "\t\t\t\t}\n"
                        "\t\t\t} else if proto == 58 && len(header)+len(payload) <= 256 {\n"
                        "\t\t\t\tisPri = true\n"
                        "\t\t\t}\n"
                        "\t\t}\n"
                        "\t}\n"
                        "\tif isPri {\n"
                        "\t\tselect {\n"
                        "\t\tcase tun.priPackets <- packet:\n"
                        "\t\t\treturn nil\n"
                        "\t\tdefault:\n"
                        "\t\t}\n"
                        "\t}\n"
                        "\tselect {\n"
                        "\tcase tun.packets <- packet:\n"
                        "\t\treturn nil\n"
                        "\tcase <-tun.closed:\n"
                        "\t\tpacket.Release()\n"
                        "\t\treturn os.ErrClosed\n"
                        "\t}",
                    ),
                ]
                if all(o in ns_code for o, _ in q_repls):
                    for o, n in q_repls:
                        ns_code = ns_code.replace(o, n, 1)
                    ns_changed = True
                    print(f"  ✔ [WARP/NetstackQ] 已为 {ns_path} 注入 V5.9.58 64包批读+FQ-CoDel 16包配额公平调度+窗口跃迁安全CAKE纯ACK去重 (2048普通FIFO + 256高优)")
                else:
                    print(f"  ⚠ [WARP/NetstackQ] {ns_path} 双优先级队列锚点未全匹配，跳过")
            # [WG-MSS-CLAMP-V5.9.58] 借鉴 iptables --tcp-flags SYN,RST SYN -j TCPMSS 与 gVisor TXChecksumOffload 规范：
            # 1) 严格按 IP 头 totalLen 截断，防止缓冲尾部填充字节污染奇偏移校验和；
            # 2) 改包前先全量校验 TCP 伪首部校验和，若遇到 offload/未计算校验和(0)则直接跳过绝不破坏原包；
            # 3) 兼容小于 1280 的用户 MTU，上限钳位至 Cloudflare WARP/Tailscale 安全 1280 包络。
            if "[WG-MSS-CLAMP-V5.9.58]" in ns_code:
                print(f"  ✔ [WARP/MSSClamp] {ns_path} 已包含 V5.9.58 校验和预检型 TCP SYN MSS 钳位 (幂等跳过)")
            else:
                mss_anchor = "\tif isPri {\n\t\tselect {\n\t\tcase tun.priPackets <- packet:"
                mss_inject = (
                    "\t// [WG-MSS-CLAMP-V5.9.58] 校验和预检 + IP totalLen 严格边界 + SYN,RST==SYN + min(tun.MTU(),1280) 安全钳位\n"
                    "\tif pkt := packet.Bytes(); len(pkt) >= 44 {\n"
                    "\t\tvar ipHL, totalLen int\n"
                    "\t\tvar maxMSS uint16\n"
                    "\t\teffMTU := 1280\n"
                    "\t\tif m, merr := tun.MTU(); merr == nil && m > 0 && m < effMTU {\n"
                    "\t\t\teffMTU = m\n"
                    "\t\t}\n"
                    "\t\tver := pkt[0] >> 4\n"
                    "\t\tif ver == 4 && pkt[9] == 6 && (pkt[6]&0x1f) == 0 && pkt[7] == 0 {\n"
                    "\t\t\tipHL = int(pkt[0]&0x0f) * 4\n"
                    "\t\t\ttotalLen = int(pkt[2])<<8 | int(pkt[3])\n"
                    "\t\t\tif ipHL >= 20 && totalLen >= ipHL+20 && totalLen <= len(pkt) && effMTU > 40 {\n"
                    "\t\t\t\tmaxMSS = uint16(effMTU - 40)\n"
                    "\t\t\t}\n"
                    "\t\t} else if ver == 6 && pkt[6] == 6 {\n"
                    "\t\t\tipHL = 40\n"
                    "\t\t\tpl := int(pkt[4])<<8 | int(pkt[5])\n"
                    "\t\t\ttotalLen = 40 + pl\n"
                    "\t\t\tif pl >= 20 && totalLen <= len(pkt) && effMTU > 60 {\n"
                    "\t\t\t\tmaxMSS = uint16(effMTU - 60)\n"
                    "\t\t\t}\n"
                    "\t\t}\n"
                    "\t\tif maxMSS >= 536 && (pkt[ipHL+13]&0x06) == 0x02 {\n"
                    "\t\t\ttcpHL := int(pkt[ipHL+12]>>4) * 4\n"
                    "\t\t\toptEnd := ipHL + tcpHL\n"
                    "\t\t\tcsumOff := ipHL + 16\n"
                    "\t\t\tif tcpHL > 20 && optEnd <= totalLen {\n"
                    "\t\t\t\toldC := uint16(pkt[csumOff])<<8 | uint16(pkt[csumOff+1])\n"
                    "\t\t\t\tif oldC != 0 {\n"
                    "\t\t\t\t\t// 校验完整 TCP 伪首部校验和，若遇到 TXChecksumOffload/异常布局则跳过不改包\n"
                    "\t\t\t\t\ttcpLen := totalLen - ipHL\n"
                    "\t\t\t\t\tvar vsum uint32\n"
                    "\t\t\t\t\tif ver == 4 {\n"
                    "\t\t\t\t\t\tfor k := 12; k < 20; k += 2 {\n"
                    "\t\t\t\t\t\t\tvsum += uint32(pkt[k])<<8 | uint32(pkt[k+1])\n"
                    "\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t} else {\n"
                    "\t\t\t\t\t\tfor k := 8; k < 40; k += 2 {\n"
                    "\t\t\t\t\t\t\tvsum += uint32(pkt[k])<<8 | uint32(pkt[k+1])\n"
                    "\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t}\n"
                    "\t\t\t\t\tvsum += 6 + uint32(tcpLen)\n"
                    "\t\t\t\t\tfor k := ipHL; k+1 < totalLen; k += 2 {\n"
                    "\t\t\t\t\t\tvsum += uint32(pkt[k])<<8 | uint32(pkt[k+1])\n"
                    "\t\t\t\t\t}\n"
                    "\t\t\t\t\tif tcpLen%2 == 1 {\n"
                    "\t\t\t\t\t\tvsum += uint32(pkt[totalLen-1]) << 8\n"
                    "\t\t\t\t\t}\n"
                    "\t\t\t\t\tfor vsum>>16 != 0 {\n"
                    "\t\t\t\t\t\tvsum = (vsum & 0xffff) + (vsum >> 16)\n"
                    "\t\t\t\t\t}\n"
                    "\t\t\t\t\tif uint16(vsum) == 0xffff {\n"
                    "\t\t\t\t\t\tupdCsumWord := func(oldW, newW uint16) {\n"
                    "\t\t\t\t\t\t\tcurC := uint16(pkt[csumOff])<<8 | uint16(pkt[csumOff+1])\n"
                    "\t\t\t\t\t\t\tcs := uint32(^curC) + uint32(^oldW) + uint32(newW)\n"
                    "\t\t\t\t\t\t\tfor cs>>16 != 0 {\n"
                    "\t\t\t\t\t\t\t\tcs = (cs & 0xffff) + (cs >> 16)\n"
                    "\t\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t\t\tnc := ^uint16(cs)\n"
                    "\t\t\t\t\t\t\tpkt[csumOff] = byte(nc >> 8)\n"
                    "\t\t\t\t\t\t\tpkt[csumOff+1] = byte(nc)\n"
                    "\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t\tfor opt := ipHL + 20; opt < optEnd; {\n"
                    "\t\t\t\t\t\t\tkind := pkt[opt]\n"
                    "\t\t\t\t\t\t\tif kind == 0 {\n"
                    "\t\t\t\t\t\t\t\tbreak\n"
                    "\t\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t\t\tif kind == 1 {\n"
                    "\t\t\t\t\t\t\t\topt++\n"
                    "\t\t\t\t\t\t\t\tcontinue\n"
                    "\t\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t\t\tif opt+1 >= optEnd {\n"
                    "\t\t\t\t\t\t\t\tbreak\n"
                    "\t\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t\t\tolen := int(pkt[opt+1])\n"
                    "\t\t\t\t\t\t\tif olen < 2 || opt+olen > optEnd {\n"
                    "\t\t\t\t\t\t\t\tbreak\n"
                    "\t\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t\t\tif kind == 2 && olen == 4 {\n"
                    "\t\t\t\t\t\t\t\toff := opt + 2\n"
                    "\t\t\t\t\t\t\t\toldMSS := uint16(pkt[off])<<8 | uint16(pkt[off+1])\n"
                    "\t\t\t\t\t\t\t\tif oldMSS > maxMSS {\n"
                    "\t\t\t\t\t\t\t\t\tif (off-ipHL)%2 == 0 {\n"
                    "\t\t\t\t\t\t\t\t\t\tpkt[off] = byte(maxMSS >> 8)\n"
                    "\t\t\t\t\t\t\t\t\t\tpkt[off+1] = byte(maxMSS)\n"
                    "\t\t\t\t\t\t\t\t\t\tupdCsumWord(oldMSS, maxMSS)\n"
                    "\t\t\t\t\t\t\t\t\t} else {\n"
                    "\t\t\t\t\t\t\t\t\t\toldW1 := uint16(pkt[off-1])<<8 | uint16(pkt[off])\n"
                    "\t\t\t\t\t\t\t\t\t\tnewW1 := uint16(pkt[off-1])<<8 | uint16(byte(maxMSS>>8))\n"
                    "\t\t\t\t\t\t\t\t\t\tvar nextB byte\n"
                    "\t\t\t\t\t\t\t\t\t\tif off+2 < totalLen {\n"
                    "\t\t\t\t\t\t\t\t\t\t\tnextB = pkt[off+2]\n"
                    "\t\t\t\t\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t\t\t\t\t\toldW2 := uint16(pkt[off+1])<<8 | uint16(nextB)\n"
                    "\t\t\t\t\t\t\t\t\t\tnewW2 := uint16(byte(maxMSS))<<8 | uint16(nextB)\n"
                    "\t\t\t\t\t\t\t\t\t\tpkt[off] = byte(maxMSS >> 8)\n"
                    "\t\t\t\t\t\t\t\t\t\tpkt[off+1] = byte(maxMSS)\n"
                    "\t\t\t\t\t\t\t\t\t\tupdCsumWord(oldW1, newW1)\n"
                    "\t\t\t\t\t\t\t\t\t\tupdCsumWord(oldW2, newW2)\n"
                    "\t\t\t\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t\t\t\tbreak\n"
                    "\t\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t\t\topt += olen\n"
                    "\t\t\t\t\t\t}\n"
                    "\t\t\t\t\t}\n"
                    "\t\t\t\t}\n"
                    "\t\t\t}\n"
                    "\t\t}\n"
                    "\t}\n"
                )
                if mss_anchor in ns_code:
                    ns_code = ns_code.replace(mss_anchor, mss_inject + mss_anchor, 1)
                    ns_changed = True
                    print(f"  ✔ [WARP/MSSClamp] 已在 {ns_path} 注入 V5.9.58 校验和预检型 TCP SYN MSS 钳位 (min(tun.MTU(),1280), RFC 1624)")
                else:
                    print(f"  ⚠ [WARP/MSSClamp] 未能在 {ns_path} 匹配 isPri 锚点，跳过")
            if ns_changed:
                with open(ns_path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(ns_code)

        with open("go.mod", "r", encoding="utf-8") as f:
            gomod = f.read()
        replace_line = "replace golang.zx2c4.com/wireguard => ./_wg_patched"
        if replace_line not in gomod:
            with open("go.mod", "a", encoding="utf-8", newline="\n") as f:
                f.write("\n" + replace_line + "\n")
            subprocess.run(["go", "mod", "tidy"], check=True)
            print("  ✔ [WARP/FastHeal] 已在 go.mod 写入本地 wireguard-go replace 映射并同步依赖")

    # 8.6 WireGuard 专用 gVisor 协议栈高速调优 ([WG-GVISOR-SPEED-V5.9.68])
    #     保留 Cubic/SACK/大窗口快路径；关闭该专用栈的 RACK/TLP，避免批处理乱序被误判为丢包。
    if enable_gvisor:
        gv_targets = []
        for base_dir in ("proxy/wireguard", os.path.join("_wg_patched", "tun", "netstack")):
            if not os.path.exists(base_dir):
                continue
            for root_d, _, fnames in os.walk(base_dir):
                for fn in fnames:
                    if fn.endswith(".go") and not fn.endswith("_test.go"):
                        gv_targets.append(os.path.join(root_d, fn))

        gv_patched_files = 0
        createnic_re = re.compile(
            r'^([ \t]*)(?:if\s+)?(?:[a-zA-Z0-9_,\s]+:?=\s*)?([a-zA-Z0-9_.]+)\.CreateNIC(?:WithOptions)?\s*\(',
            re.MULTILINE,
        )
        def _wrap_createnic_ep(src: str, q_cap: int):
            """Safely wrap the 2nd argument (LinkEndpoint) of CreateNIC/CreateNICWithOptions."""
            m = re.search(r'\.CreateNIC(?:WithOptions)?\s*\(', src)
            if not m:
                return src, False
            open_idx = m.end() - 1
            depth = 0
            comma_positions = []
            close_idx = -1
            i = open_idx
            n = len(src)
            while i < n:
                ch = src[i]
                if ch == '(':
                    depth += 1
                elif ch == ')':
                    depth -= 1
                    if depth == 0:
                        close_idx = i
                        break
                elif ch == ',' and depth == 1:
                    comma_positions.append(i)
                i += 1
            if close_idx == -1 or not comma_positions:
                return src, False
            arg2_start = comma_positions[0] + 1
            arg2_end = comma_positions[1] if len(comma_positions) >= 2 else close_idx
            raw_arg2 = src[arg2_start:arg2_end]
            ep_expr = raw_arg2.strip()
            if not ep_expr or "wgWrapBackpressureEP(" in ep_expr:
                return src, False
            lead_ws = raw_arg2[:len(raw_arg2) - len(raw_arg2.lstrip())]
            trail_ws = raw_arg2[len(raw_arg2.rstrip()):]
            wrapped = f"{lead_ws}wgWrapBackpressureEP({ep_expr}, {q_cap}){trail_ws}"
            return src[:arg2_start] + wrapped + src[arg2_end:], True

        bp_helper_code = """
// [WG-BP-CHAN-V5.9.62] 为 gVisor channel.Endpoint 提供有界阻塞背压，防止突发队列满静默尾丢触发 TCP 拥塞崩塌；关闭/超时立刻放行杜绝死锁
type wgBPChannelEP struct {
\t*channel.Endpoint
\tcap    int
\tclosed atomic.Bool
}

func wgWrapBackpressureEP(ep stack.LinkEndpoint, qCap int) stack.LinkEndpoint {
\tif qCap <= 0 {
\t\treturn ep
\t}
\tch, ok := any(ep).(*channel.Endpoint)
\tif !ok || ch == nil {
\t\treturn ep
\t}
\treturn &wgBPChannelEP{Endpoint: ch, cap: qCap}
}

func (e *wgBPChannelEP) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
\tneed := pkts.Len()
\tif need > 0 && !e.closed.Load() && e.Endpoint.IsAttached() {
\t\tvar deadline time.Time
\t\twait := 100 * time.Microsecond
\t\tfor spin := 0; e.Endpoint.NumQueued()+need > e.cap; spin++ {
\t\t\tif e.closed.Load() || !e.Endpoint.IsAttached() {
\t\t\t\tbreak
\t\t\t}
\t\t\tif spin < 2 {
\t\t\t\truntime.Gosched()
\t\t\t\tcontinue
\t\t\t}
\t\t\tif deadline.IsZero() {
\t\t\t\tdeadline = time.Now().Add(12 * time.Millisecond)
\t\t\t} else if time.Now().After(deadline) {
\t\t\t\tbreak
\t\t\t}
\t\t\ttime.Sleep(wait)
\t\t\tif wait < time.Millisecond {
\t\t\t\twait *= 2
\t\t\t\tif wait > time.Millisecond {
\t\t\t\t\twait = time.Millisecond
\t\t\t\t}
\t\t\t}
\t\t}
\t}
\treturn e.Endpoint.WritePackets(pkts)
}

func (e *wgBPChannelEP) Close() {
\te.closed.Store(true)
\te.Endpoint.Close()
}
"""

        for fp in gv_targets:
            with open(fp, "r", encoding="utf-8") as f:
                code = f.read()
            if "gvisor.dev/gvisor/pkg/tcpip" not in code or ".CreateNIC" not in code:
                continue

            changed_gv = False
            if "[WG-GVISOR-RACK-OFF-V5.9.68]" in code:
                gv_patched_files += 1
                print(f"  ✔ [WARP/gVisor-Stack] {fp} 已包含 V5.9.68 no-RACK/TLP 调优 (幂等跳过)")
            elif "[WG-GVISOR-SPEED-V4.2]" in code:
                # 旧版本已注入时只替换唯一恢复选项，不重建整段代码，避免覆盖用户/上游后续调整。
                old_recovery = "rackOpt := tcpip.TCPRecovery(tcpip.TCPRACKLossDetection)"
                if code.count(old_recovery) != 1 or code.count("&rackOpt") != 1:
                    raise RuntimeError(f"❌ [WARP/gVisor-Stack] {fp} 未找到唯一的旧 RACK/TLP 锚点，拒绝盲改")
                code = code.replace(
                    old_recovery,
                    "recoveryOpt := tcpip.TCPRecovery(0) // [WG-GVISOR-RACK-OFF-V5.9.68] 借鉴 Xray-core PR #5600：高负载/批处理乱序下关闭 RACK/TLP，避免错误恢复触发连接卡顿",
                    1,
                ).replace("&rackOpt", "&recoveryOpt", 1)
                code = code.replace("[WG-GVISOR-SPEED-V4.2]", "[WG-GVISOR-SPEED-V5.9.68]", 1)
                changed_gv = True
                gv_patched_files += 1
                print(f"  ✔ [WARP/gVisor-Stack] {fp} 已从 V4.2 原地升级至 V5.9.68 no-RACK/TLP")
            else:
                m_nic = createnic_re.search(code)
                if not m_nic:
                    continue

                indent = m_nic.group(1)
                stack_var = m_nic.group(2)

                # 确保导入 time / tcpip / tcp
                for req_pkg in (
                    '"time"',
                    '"gvisor.dev/gvisor/pkg/tcpip"',
                    '"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"',
                ):
                    if req_pkg not in code:
                        code, n_imp = re.subn(
                            r'(import\s*\(\s*\r?\n)',
                            r'\1\t' + req_pkg + '\n',
                            code,
                            count=1,
                        )
                        if n_imp == 0:
                            print(f"  ⚠ [WARP/gVisor-Stack] {fp} 缺少 {req_pkg} 且无法自动补 import，跳过")
                            code = None
                            break
                if code is None:
                    continue

                m_nic = createnic_re.search(code)
                if not m_nic:
                    continue

                inject_block = (
                    f"{indent}{{ // [WG-GVISOR-SPEED-V5.9.68]\n"
                    f"{indent}\tsackOpt := tcpip.TCPSACKEnabled(true)\n"
                    f"{indent}\t_ = {stack_var}.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)\n"
                    f"{indent}\tdelayOpt := tcpip.TCPDelayEnabled(false)\n"
                    f"{indent}\t_ = {stack_var}.SetTransportProtocolOption(tcp.ProtocolNumber, &delayOpt)\n"
                    f"{indent}\tccOpt := tcpip.CongestionControlOption(\"cubic\")\n"
                    f"{indent}\t_ = {stack_var}.SetTransportProtocolOption(tcp.ProtocolNumber, &ccOpt)\n"
                    f"{indent}\trecoveryOpt := tcpip.TCPRecovery(0) // [WG-GVISOR-RACK-OFF-V5.9.68] 借鉴 Xray-core PR #5600：高负载/批处理乱序下关闭 RACK/TLP，避免错误恢复触发连接卡顿\n"
                    f"{indent}\t_ = {stack_var}.SetTransportProtocolOption(tcp.ProtocolNumber, &recoveryOpt)\n"
                    f"{indent}\tminRTO := tcpip.TCPMinRTOOption(250 * time.Millisecond)\n"
                    f"{indent}\t_ = {stack_var}.SetTransportProtocolOption(tcp.ProtocolNumber, &minRTO)\n"
                    f"{indent}\trcvBuf := tcpip.TCPReceiveBufferSizeRangeOption{{Min: 524288, Default: 8 * 1024 * 1024, Max: 32 * 1024 * 1024}}\n"
                    f"{indent}\t_ = {stack_var}.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBuf)\n"
                    f"{indent}\tsndBuf := tcpip.TCPSendBufferSizeRangeOption{{Min: 524288, Default: 6 * 1024 * 1024, Max: 32 * 1024 * 1024}}\n"
                    f"{indent}\t_ = {stack_var}.SetTransportProtocolOption(tcp.ProtocolNumber, &sndBuf)\n"
                    f"{indent}\tmodOpt := tcpip.TCPModerateReceiveBufferOption(true)\n"
                    f"{indent}\t_ = {stack_var}.SetTransportProtocolOption(tcp.ProtocolNumber, &modOpt)\n"
                    f"{indent}}}\n"
                )
                pos = m_nic.start()
                code = code[:pos] + inject_block + code[pos:]

                # 扩容过小的 TUN channel 队列（256/512/1024/2048 -> 8192）
                code = re.sub(
                    r'channel\.New\(\s*(?:256|512|1024|2048)\s*,',
                    'channel.New(8192,',
                    code,
                )
                changed_gv = True
                gv_patched_files += 1
                print(f"  ✔ [WARP/gVisor-Stack] 已向 {fp} ({stack_var}) 注入 V5.9.68 协议栈高速套件 (Cubic+SACK+no-RACK/TLP+512K保底/8M/6M/32M窗+8192队列)")

            # [WG-BP-CHAN-V5.9.62] 仅对实际使用 channel.New 的文件在 CreateNIC 参数处挂接有界阻塞背压包装
            if "[WG-BP-CHAN-V5.9.62]" in code:
                print(f"  ✔ [WARP/gVisor-BP] {fp} 已包含 V5.9.62 channel.Endpoint 有界背压包装 (幂等跳过)")
            elif "channel.New(" in code and '"gvisor.dev/gvisor/pkg/tcpip/link/channel"' in code:
                m_qcap = re.search(r'channel\.New\(\s*(\d+)\s*,', code)
                q_cap = int(m_qcap.group(1)) if m_qcap else 8192
                bp_code, wrapped_ok = _wrap_createnic_ep(code, q_cap)
                if wrapped_ok:
                    imp_ok = True
                    for req_pkg in (
                        '"runtime"',
                        '"sync/atomic"',
                        '"time"',
                        '"gvisor.dev/gvisor/pkg/tcpip"',
                        '"gvisor.dev/gvisor/pkg/tcpip/stack"',
                    ):
                        if req_pkg not in bp_code:
                            bp_code, n_imp = re.subn(
                                r'(import\s*\(\s*\r?\n)',
                                r'\1\t' + req_pkg + '\n',
                                bp_code,
                                count=1,
                            )
                            if n_imp == 0:
                                imp_ok = False
                                break
                    if imp_ok:
                        code = bp_code.rstrip() + "\n" + bp_helper_code
                        changed_gv = True
                        print(f"  ✔ [WARP/gVisor-BP] 已为 {fp} 挂接 V5.9.62 channel.Endpoint 有界阻塞背压 (cap={q_cap}, 12ms上限防死锁)")
                    else:
                        print(f"  ⚠ [WARP/gVisor-BP] {fp} 缺少导入块，跳过背压包装")

            if changed_gv:
                with open(fp, "w", encoding="utf-8", newline="\n") as f:
                    f.write(code)

        if gv_patched_files == 0:
            print("  ⚠ [WARP/gVisor-Stack] 未匹配到 WireGuard gVisor CreateNIC 位置，请检查源码")
