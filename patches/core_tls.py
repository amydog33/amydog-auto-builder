import os
import re

from .common import checked_rewrite, install_go_file, write_text_transaction


def apply_core_tls_and_transport_patches():
    # Allow outbound TLS nodes without pinnedPeerCertSha256, verifyPeerCertByName,
    # ECH, or custom certificates to connect while keeping those checks and DNS/MITM strict.
    tls_cfg_path = "transport/internet/tls/config.go"
    tls_cfg_pairs = [
        (
            "type RandCarrier struct {\n"
            "\tConfig               *tls.Config\n"
            "\tRootCAs              *x509.CertPool\n"
            "\tVerifyPeerCertByName []string\n"
            "\tPinnedPeerCertSha256 [][]byte\n"
            "}",
            "type RandCarrier struct {\n"
            "\tConfig               *tls.Config\n"
            "\tRootCAs              *x509.CertPool\n"
            "\tVerifyPeerCertByName []string\n"
            "\tPinnedPeerCertSha256 [][]byte\n"
            "\tAllowUnpinnedTLS     bool\n"
            "}",
        ),
        (
            "\trandCarrier := &RandCarrier{\n"
            "\t\tRootCAs:              root,\n"
            "\t\tVerifyPeerCertByName: slices.Clone(c.VerifyPeerCertByName),\n"
            "\t\tPinnedPeerCertSha256: c.PinnedPeerCertSha256,\n"
            "\t}",
            "\trandCarrier := &RandCarrier{\n"
            "\t\tRootCAs:              root,\n"
            "\t\tVerifyPeerCertByName: slices.Clone(c.VerifyPeerCertByName),\n"
            "\t\tPinnedPeerCertSha256: c.PinnedPeerCertSha256,\n"
            "\t\tAllowUnpinnedTLS:     len(c.VerifyPeerCertByName) == 0 && len(c.PinnedPeerCertSha256) == 0 && len(c.EchConfigList) == 0 && len(c.EchServerKeys) == 0 && len(c.Certificate) == 0,\n"
            "\t}",
        ),
        (
            "func WithDestination(dest net.Destination) Option {\n"
            "\treturn func(config *tls.Config) {\n"
            "\t\tif config.ServerName == \"\" {\n"
            "\t\t\tconfig.ServerName = dest.Address.String()\n"
            "\t\t}\n"
            "\t}\n"
            "}",
            "func WithDestination(dest net.Destination) Option {\n"
            "\treturn func(config *tls.Config) {\n"
            "\t\tif config.ServerName == \"\" {\n"
            "\t\t\tconfig.ServerName = dest.Address.String()\n"
            "\t\t}\n"
            "\t\t// [ALLOW-UNPINNED-TLS] Outbound transports call WithDestination; allow TLS nodes\n"
            "\t\t// without pinnedPeerCertSha256/verifyPeerCertByName/ECH/custom certs to connect.\n"
            "\t\tif r, ok := config.Rand.(*RandCarrier); ok && r.AllowUnpinnedTLS {\n"
            "\t\t\tconfig.InsecureSkipVerify = true\n"
            "\t\t}\n"
            "\t}\n"
            "}",
        ),
    ]
    tls_cfg_updated = checked_rewrite(tls_cfg_path, tls_cfg_pairs)

    # WithDestination also sets InsecureSkipVerify for unpinned TLS. Only an
    # explicit certificate check takes precedence over the WARP endpoint key.
    warp_path = "transport/internet/masque/warp.go"
    warp_pairs = [
        (
            '\t"github.com/xtls/xray-core/common/errors"\n',
            '\t"github.com/xtls/xray-core/common/errors"\n'
            '\txraytls "github.com/xtls/xray-core/transport/internet/tls"\n',
        ),
        (
            "\tif tlsConfig.InsecureSkipVerify == true {\n"
            "\t\treturn nil // pcs or vcn or both\n"
            "\t}",
            "\tif r, ok := tlsConfig.Rand.(*xraytls.RandCarrier); ok &&\n"
            "\t\t(len(r.PinnedPeerCertSha256) > 0 || len(r.VerifyPeerCertByName) > 0) {\n"
            "\t\treturn nil // Xray's TLS callback verifies the certificate.\n"
            "\t}",
        ),
    ]
    warp_updated = checked_rewrite(warp_path, warp_pairs)

    path = "transport/internet/tls/tls.go"
    clients = ("tlsConn := tls.Client(c, config)", "utlsConn := utls.UClient(c, copyConfig(config), *fingerprint)")
    updated = checked_rewrite(path, [(line, "c = WrapRecordFragment(c)\n\t" + line) for line in clients])
    install_go_file("transport_tls/record_fragment.go", "transport/internet/tls/record_fragment.go")
    install_go_file("masque/zz_warp_verification_test.go", "transport/internet/masque/zz_warp_verification_test.go")
    write_text_transaction({tls_cfg_path: tls_cfg_updated, warp_path: warp_updated, path: updated})
    print("  ✔ [TLS Unpinned] 已放行无固定证书/无 verifyPeerCertByName/无 ECH 的出站 TLS 节点 (保留固定证书/ECH/DNS/MITM 校验)")

    # =========================================================================
    # 3. 解除公网无 TLS VLESS 限制 (幂等保护 + 排除测试与注释)
    # =========================================================================
    patched_vless = False
    already_patched_vless = False
    for root, _, files in sorted(os.walk("infra/conf")):
        for fname in sorted(files):
            if not fname.endswith(".go") or fname.endswith("_test.go"):
                continue
            fpath = os.path.join(root, fname)
            with open(fpath, "r", encoding="utf-8") as f:
                lines = f.readlines()

            if any("[ALLOW-PLAIN-VLESS]" in l for l in lines):
                already_patched_vless = True
                continue

            file_changed = False
            i = 0
            while i < len(lines):
                stripped = lines[i].lstrip()
                if (
                    stripped.startswith(("//", "/*", "*"))
                    or "vless without tls" not in lines[i].lower()
                ):
                    i += 1
                    continue

                # 向上定位最近的 return 语句，不跨越代码块边界
                start = i
                found_return = bool(re.match(r"^\s*return\b", lines[start]))
                while not found_return and start > max(0, i - 5):
                    prev = lines[start - 1].strip()
                    if prev.endswith("{") or prev == "}":
                        break
                    start -= 1
                    if re.match(r"^\s*return\b", lines[start]):
                        found_return = True

                if not found_return:
                    i += 1
                    continue

                # 剥离字符串字面量和行尾注释后再配平圆括号，避免误删后续代码
                paren_depth = 0
                end = start
                limit = min(len(lines) - 1, start + 10)
                while end <= limit:
                    clean = re.sub(r'"(?:\\.|[^"\\])*"', '""', lines[end]).split("//", 1)[0]
                    if end == start and "(" not in clean:
                        break
                    paren_depth += clean.count("(") - clean.count(")")
                    if paren_depth <= 0:
                        break
                    end += 1

                if paren_depth != 0:
                    i += 1
                    continue

                indent = lines[start][: len(lines[start]) - len(lines[start].lstrip())]
                matched_snippet = "".join(lines[start : end + 1]).strip()
                print(
                    f"  ✔ [VLESS Conf] 在 {fpath}:{start + 1} 命中限制代码:\n"
                    f"    {matched_snippet}"
                )

                lines[start : end + 1] = [
                    f"{indent}// [ALLOW-PLAIN-VLESS] 已解除公网无 TLS VLESS 限制\n"
                ]
                file_changed = True
                patched_vless = True
                i = start + 1

            if file_changed:
                with open(fpath, "w", encoding="utf-8", newline="\n") as f:
                    f.writelines(lines)

    if not patched_vless and not already_patched_vless:
        raise RuntimeError("❌ 未能在 infra/conf 中找到 vless without TLS 限制代码！")
    elif already_patched_vless and not patched_vless:
        print("  ✔ [VLESS Conf] 已解除公网无 TLS VLESS 限制 (幂等跳过)")

    # 4. gRPC BDP 4MB/16MB 窗口扩张
    # =========================================================================
    grpc_dial_file = "transport/internet/grpc/dial.go"
    if os.path.exists(grpc_dial_file):
        with open(grpc_dial_file, "r", encoding="utf-8") as f:
            code = f.read()

        grpc_turbo_opts = """
    \t\t// [TURBO-BDP] 强行撑大 gRPC HTTP/2 流控窗口至 4MB/16MB
    \t\tgrpc.WithInitialWindowSize(4 * 1024 * 1024),
    \t\tgrpc.WithInitialConnWindowSize(16 * 1024 * 1024),
    \t\tgrpc.WithWriteBufferSize(256 * 1024),
    \t\tgrpc.WithReadBufferSize(256 * 1024),
    """
        if "[TURBO-BDP]" not in code:
            code, n_grpc = re.subn(
                r"((?:opts|dialOptions)\s*:=\s*\[\]grpc\.DialOption\{)",
                r"\1" + grpc_turbo_opts,
                code,
                count=1,
            )
            if n_grpc == 0:
                raise RuntimeError(f"❌ [gRPC Turbo] 未能在 {grpc_dial_file} 匹配 DialOption 锚点")
            with open(grpc_dial_file, "w", encoding="utf-8") as f:
                f.write(code)
            print("  ✔ [gRPC Turbo] 已成功植入 4MB/16MB HTTP/2 流控大窗口")

    # =========================================================================
    # 4.1 WebSocket 环形收发缓冲扩张 (64KB，借鉴 Sing-box/Mihomo 实践提升高吞吐吞吐)
    # =========================================================================
    ws_dial_file = "transport/internet/websocket/dialer.go"
    if os.path.exists(ws_dial_file):
        with open(ws_dial_file, "r", encoding="utf-8") as f:
            wscode = f.read()

        if "[TURBO-WS]" in wscode:
            print("  ✔ [WebSocket Turbo] 64KB 收发缓冲已注入 (幂等跳过)")
        else:
            if "ReadBufferSize:" in wscode:
                wscode = re.sub(r"ReadBufferSize:\s*\d+[^,\n]*,?", "ReadBufferSize: 64 * 1024, // [TURBO-WS]", wscode)
                wscode = re.sub(r"WriteBufferSize:\s*\d+[^,\n]*,?", "WriteBufferSize: 64 * 1024, // [TURBO-WS]", wscode)
                with open(ws_dial_file, "w", encoding="utf-8") as f:
                    f.write(wscode)
                print("  ✔ [WebSocket Turbo] 已将现有 WebSocket 缓冲扩张至 64KB")
            elif "&websocket.Dialer{" in wscode:
                ws_turbo = (
                    "&websocket.Dialer{\n"
                    "\t\t// [TURBO-WS] 扩充 WebSocket 收发环形缓冲至 64KB 降低高码率传输 GC 与小包系统调用\n"
                    "\t\tReadBufferSize:   64 * 1024,\n"
                    "\t\tWriteBufferSize:  64 * 1024,"
                )
                wscode = wscode.replace("&websocket.Dialer{", ws_turbo, 1)
                with open(ws_dial_file, "w", encoding="utf-8") as f:
                    f.write(wscode)
                print("  ✔ [WebSocket Turbo] 已成功植入 64KB WebSocket 收发大缓冲")
            else:
                raise RuntimeError(f"{ws_dial_file}: missing WebSocket Dialer anchor")

    # =========================================================================
    # 4.2 Hysteria2 BBR 修复 (移植 XTLS/Xray-core 上游 PR #7632 + #7679)
    #     1) 修复 OnPacketSent 对 bytesInFlight 重复计入导致采样偏低/退静默判定失效 (#7632)
    #     2) STARTUP 阶段防轻量 ACK 细流误触发退出 STARTUP 锁死低速 (#7679)
    # =========================================================================
    bbr_path = "transport/internet/hysteria/congestion/bbr/bbr_sender.go"
    if os.path.exists(bbr_path):
        with open(bbr_path, "r", encoding="utf-8") as f:
            bbr_code = f.read()
        if "[HY2-BBR-V5.9.28]" in bbr_code:
            print("  ✔ [Hysteria2/BBR] 已包含 PR #7632/#7679 修复 (幂等跳过)")
        else:
            old_sent = (
                "\tb.lastSentPacket = packetNumber\n"
                "\tb.bytesInFlight = bytesInFlight\n\n"
                "\tif bytesInFlight == 0 {\n"
                "\t\tb.exitingQuiescence = true\n"
                "\t}\n\n"
                "\tb.sampler.OnPacketSent(sentTime, packetNumber, bytes, bytesInFlight, isRetransmittable)"
            )
            new_sent = (
                "\tb.lastSentPacket = packetNumber\n"
                "\tb.bytesInFlight = bytesInFlight\n\n"
                "\t// [HY2-BBR-V5.9.28] quic-go 已在调用前计入 bytesInFlight，扣除当前可重传包大小防止采样重复计入 (#7632)\n"
                "\tpriorInFlight := bytesInFlight\n"
                "\tif isRetransmittable {\n"
                "\t\tpriorInFlight -= bytes\n"
                "\t\tif priorInFlight == 0 {\n"
                "\t\t\tb.exitingQuiescence = true\n"
                "\t\t}\n"
                "\t}\n\n"
                "\tb.sampler.OnPacketSent(sentTime, packetNumber, bytes, priorInFlight, isRetransmittable)"
            )
            old_app = "\tif bytesInFlight < b.getTargetCongestionWindow(1) {\n\t\tb.sampler.OnAppLimited()\n\t}"
            new_app = (
                "\ttarget := b.getTargetCongestionWindow(1)\n"
                "\tif !b.isAtFullBandwidth {\n"
                "\t\t// [HY2-BBR-V5.9.28] STARTUP 期至少半窗在途才允许退出，防止下载期 ACK 细流锁死低带宽 (#7679)\n"
                "\t\ttarget = max(target, b.congestionWindow/2)\n"
                "\t}\n"
                "\tif bytesInFlight < target {\n"
                "\t\tb.sampler.OnAppLimited()\n"
                "\t}"
            )
            if old_sent not in bbr_code or old_app not in bbr_code:
                raise RuntimeError(f"❌ [Hysteria2/BBR] 未能在 {bbr_path} 匹配 PR #7632/#7679 锚点")
            bbr_code = bbr_code.replace(old_sent, new_sent, 1).replace(old_app, new_app, 1)
            with open(bbr_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(bbr_code)
            print("  ✔ [Hysteria2/BBR] 已成功移植 PR #7632/#7679 修复 (消除 bytesInFlight 复计与 STARTUP 锁死低速)")

    # =========================================================================
    # 4.3 Hysteria2 链式代理 MTU 对齐与防 PMTUD 黑洞 (dialer.go)
    #     当 Hysteria2 走 DialerProxy (如经由 WireGuard 链式代理) 时，锁定 1200B 初始包并
    #     禁用内层 PMTUD 与 GSO，避免 1350~1452B 探测包在 WG 隧道内二次分片/丢包，并开启 15s 保活
    # =========================================================================
    hy_dialer_path = "transport/internet/hysteria/dialer.go"
    if os.path.exists(hy_dialer_path):
        with open(hy_dialer_path, "r", encoding="utf-8") as f:
            hy_code = f.read()
        if "[HY2-CHAIN-MTU-V5.9.29]" in hy_code:
            print("  ✔ [Hysteria2/ChainMTU] 已包含链式代理 1200B MTU 与防 PMTUD 保护 (幂等跳过)")
        else:
            old_idle = (
                "\tif quicParams.MaxIdleTimeout == 0 {\n"
                "\t\tquicConfig.MaxIdleTimeout = 30 * time.Second\n"
                "\t}"
            )
            new_idle = (
                old_idle
                + "\n\t// [HY2-CHAIN-MTU-V5.9.29] 链式代理(DialerProxy/WireGuard)下锁定 1200B QUIC 首包、禁用内层 PMTUD 防分片黑洞并启用 15s 保活稳住 NAT\n"
                "\tchainedProxy := c.finalMask.SocketSettings != nil && len(c.finalMask.SocketSettings.DialerProxy) > 0\n"
                "\tif chainedProxy {\n"
                "\t\tquicConfig.DisablePathMTUDiscovery = true\n"
                "\t\tif quicConfig.InitialPacketSize == 0 {\n"
                "\t\t\tquicConfig.InitialPacketSize = 1200\n"
                "\t\t}\n"
                "\t\tif quicConfig.KeepAlivePeriod == 0 {\n"
                "\t\t\tquicConfig.KeepAlivePeriod = 15 * time.Second\n"
                "\t\t}\n"
                "\t}"
            )
            old_tr = "tr := &quic.Transport{Conn: pktConn, DisableGSO: quicParams.DisableGSO}"
            new_tr = "tr := &quic.Transport{Conn: pktConn, DisableGSO: quicParams.DisableGSO || chainedProxy}"
            if old_idle not in hy_code or old_tr not in hy_code:
                raise RuntimeError(f"❌ [Hysteria2/ChainMTU] 未能在 {hy_dialer_path} 匹配 quicConfig/Transport 锚点")
            hy_code = hy_code.replace(old_idle, new_idle, 1).replace(old_tr, new_tr, 1)
            with open(hy_dialer_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(hy_code)
            print("  ✔ [Hysteria2/ChainMTU] 已为链式 Hysteria2 锁定 1200B QUIC 首包、禁用内层 PMTUD/GSO 并开启 15s 保活")

    # =========================================================================
    # 5. 动态提取变量注入 UDP 10091 HUD 单连接复用广播钩子 (幂等保护)
    # =========================================================================
    disp_path = "app/dispatcher/default.go"
    if os.path.exists(disp_path):
        with open(disp_path, "r", encoding="utf-8") as f:
            content = f.read()

        if 'stdnet "net"' not in content:
            content = content.replace("import (", 'import (\n\tstdnet "net"', 1)
        if '"sync"' not in content:
            content = content.replace("import (", 'import (\n\t"sync"', 1)

        hud_func = """
    var (
    \thudOnce sync.Once
    \thudCh   chan string
    )

    func notifyHUD(tag string, dest string) {
    \tif dest == "" {
    \t\treturn
    \t}
    \thudOnce.Do(func() {
    \t\thudCh = make(chan string, 256)
    \t\tgo func() {
    \t\t\tconn, err := stdnet.Dial("udp", "127.0.0.1:10091")
    \t\t\tif err != nil {
    \t\t\t\tfor range hudCh {
    \t\t\t\t}
    \t\t\t\treturn
    \t\t\t}
    \t\t\tdefer conn.Close()
    \t\t\tfor msg := range hudCh {
    \t\t\t\t_, _ = conn.Write([]byte(msg))
    \t\t\t}
    \t\t}()
    \t})
    \tselect {
    \tcase hudCh <- tag + "|" + dest:
    \tdefault:
    \t}
    }
    """
        if "func notifyHUD" not in content:
            content += hud_func

        if "notifyHUD(" not in content.split("func notifyHUD")[0]:
            lines = content.splitlines()
            new_lines = []
            hud_hooks = 0

            for line in lines:
                new_lines.append(line)
                if "taking detour" in line and not line.strip().startswith("//"):
                    indent = line[: len(line) - len(line.lstrip())]
                    m_vars = re.search(
                        r'taking detour \[\",\s*([^,]+),\s*\"\] for \[\",\s*([^,\)]+)', line
                    )
                    if m_vars:
                        t_var = m_vars.group(1).strip()
                        d_var = m_vars.group(2).strip()
                        d_call = (
                            f"{d_var}.String()" if not d_var.endswith(".String()") else d_var
                        )
                        new_lines.append(f"{indent}notifyHUD({t_var}, {d_call})")
                        hud_hooks += 1
                    else:
                        parts = line.split('taking detour ["')
                        if len(parts) > 1:
                            sub = parts[1].split(",")
                            if len(sub) > 1:
                                raw_t = sub[1].strip()
                                new_lines.append(
                                    f"{indent}notifyHUD({raw_t}, destination.String())"
                                )
                                hud_hooks += 1

            with open(disp_path, "w", encoding="utf-8") as f:
                f.write("\n".join(new_lines))
            print(f"  ✔ [HUD] 成功注入 {hud_hooks} 处真实出站决断 HUD 广播钩子")
        else:
            print("  ✔ [HUD] 广播钩子已存在 (幂等跳过)")
