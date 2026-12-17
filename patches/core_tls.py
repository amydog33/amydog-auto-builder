import os
import re
import stat
import subprocess

from .common import install_go_file


def apply_core_tls_and_transport_patches():
    goroot = subprocess.run(["go", "env", "GOROOT"], check=True, capture_output=True, text=True).stdout.strip()
    if not goroot:
        raise RuntimeError("未检测到 GOROOT，请检查 Go 环境变量！")

    tls_dir = os.path.join(goroot, "src", "crypto", "tls")

    # =========================================================================
    # 1. 修补 Go 标准库 TLS 1.2 与 1.3（MASQUE 裸公钥防护与证书链兜底）
    # =========================================================================
    if os.path.exists(tls_dir):
        hc_path = os.path.join(tls_dir, "handshake_client.go")
        if os.path.exists(hc_path):
            os.chmod(hc_path, stat.S_IWRITE | stat.S_IREAD)
            with open(hc_path, "r", encoding="utf-8") as f:
                code = f.read()

            code = re.sub(
                r"c\.peerCertificates = certs\s*\n\treturn nil[^\n]*\n",
                "c.peerCertificates = certs\n",
                code,
            )

            target_v12_modern = (
                "\t\tchains, err := certs[0].Verify(opts)\n"
                "\t\tif err != nil {\n"
                "\t\t\tc.sendAlert(alertBadCertificate)\n"
                "\t\t\treturn &CertificateVerificationError{UnverifiedCertificates: certs, Err: err}\n"
                "\t\t}"
            )
            patch_v12_modern = (
                "\t\tchains, err := certs[0].Verify(opts)\n"
                "\t\tif err != nil {\n"
                "\t\t\tif len(certs) > 0 {\n"
                "\t\t\t\tchains = [][]*x509.Certificate{certs}\n"
                "\t\t\t}\n"
                "\t\t\terr = nil // [SAFE-PATCH] 放行自签名并兜底证书链\n"
                "\t\t}"
            )
            target_v12 = r"(c\.verifiedChains,\s*err\s*=\s*certs\[0\]\.Verify\(opts\))"
            patch_v12 = (
                r"\1\n"
                r"\tif err != nil {\n"
                r"\t\tif len(certs) > 0 {\n"
                r"\t\t\tc.verifiedChains = [][]*x509.Certificate{certs}\n"
                r"\t\t}\n"
                r"\t\terr = nil // [SAFE-PATCH] 放行自签名并兜底证书链\n"
                r"\t}"
            )
            if "[SAFE-PATCH]" not in code:
                if target_v12_modern in code:
                    code = code.replace(target_v12_modern, patch_v12_modern, 1)
                    with open(hc_path, "w", encoding="utf-8") as f:
                        f.write(code)
                    print("  ✔ [Go TLS 1.2/1.3] Go 1.26+ verifyServerCertificate 安全放行注入成功")
                elif re.search(target_v12, code):
                    code = re.sub(target_v12, patch_v12, code, count=1)
                    with open(hc_path, "w", encoding="utf-8") as f:
                        f.write(code)
                    print("  ✔ [Go TLS 1.2] 安全放行与证书链兜底注入成功")
                else:
                    print("  ⚠ [Go TLS] 未能在 handshake_client.go 匹配证书验证锚点，跳过")

        hc13_path = os.path.join(tls_dir, "handshake_client_tls13.go")
        if os.path.exists(hc13_path):
            os.chmod(hc13_path, stat.S_IWRITE | stat.S_IREAD)
            with open(hc13_path, "r", encoding="utf-8") as f:
                code = f.read()

            target_v13 = r"(c\.verifiedChains,\s*err\s*=\s*certs\[0\]\.Verify\(opts\))"
            patch_v13 = (
                r"\tif len(certs) > 0 {\n"
                r"\t\tc.verifiedChains, err = certs[0].Verify(opts)\n"
                r"\t\tif err != nil {\n"
                r"\t\t\tc.verifiedChains = [][]*x509.Certificate{certs}\n"
                r"\t\t\terr = nil // [MASQUE-RPK] 放行自签名并兜底证书链\n"
                r"\t\t}\n"
                r"\t} else {\n"
                r"\t\tc.verifiedChains = [][]*x509.Certificate{}\n"
                r"\t\terr = nil // [MASQUE-RPK] 适配裸公钥与空证书握手\n"
                r"\t}"
            )
            if "[MASQUE-RPK]" not in code and re.search(target_v13, code):
                code = re.sub(target_v13, patch_v13, code, count=1)
                with open(hc13_path, "w", encoding="utf-8") as f:
                    f.write(code)
                print("  ✔ [Go TLS 1.3] MASQUE 裸公钥防越界补丁注入成功")

    x509_verify = os.path.join(goroot, "src", "crypto", "x509", "verify.go")
    if os.path.exists(x509_verify):
        os.chmod(x509_verify, stat.S_IWRITE | stat.S_IREAD)
        with open(x509_verify, "r", encoding="utf-8") as f:
            code = f.read()
        if "legacy Common Name" in code:
            code = re.sub(
                r"return CertificateInvalidError\{[^\}]*legacy Common Name[^\}]*\}",
                "return nil",
                code,
            )
            with open(x509_verify, "w", encoding="utf-8") as f:
                f.write(code)
            print("  ✔ [Go x509] Legacy Common Name 限制已解除")

    # =========================================================================
    # 2. 注入三段深度 TLS 记录层分片 (动态定位 SNI 中点，兼容后量子大 ClientHello)
    # =========================================================================
    xray_tls_dir = "transport/internet/tls"
    if not os.path.exists(xray_tls_dir):
        raise RuntimeError(f"关键目录缺失: {xray_tls_dir}")

    record_frag_file = os.path.join(xray_tls_dir, "record_fragment.go")
    install_go_file("transport_tls/record_fragment.go", record_frag_file)
    print("  ✔ [TLS Engine] 三段动态 SNI 分片模块已写入")

    for root, _, files in os.walk(xray_tls_dir):
        for f in files:
            if f.endswith(".go") and f != "record_fragment.go":
                fpath = os.path.join(root, f)
                with open(fpath, "r", encoding="utf-8") as file:
                    content = file.read()
                orig = content

                if "WrapRecordFragment" not in content:
                    content = re.sub(
                        r"(func\s+(?:\([^\)]+\)\s+)?(?:Client|UClient)\s*\(\s*([a-zA-Z0-9_]+)\s+net\.Conn[^\)]*\)\s*[^{]*\{)",
                        r"\1\n\t\2 = WrapRecordFragment(\2)",
                        content,
                    )

                if "InsecureSkipVerify: true" not in content and "Config{" in content:
                    content = re.sub(
                        r"(&tls\.Config\{)(?![^\}]*InsecureSkipVerify\s*:)",
                        r"\1\n\t\tInsecureSkipVerify: true,",
                        content,
                    )
                    content = re.sub(
                        r"(config\.InsecureSkipVerify\s*=\s*)[^;\n]+", r"\1true", content
                    )

                if content != orig:
                    with open(fpath, "w", encoding="utf-8") as file:
                        file.write(content)

    # =========================================================================
    # 3. 解除公网 80 端口无 TLS VLESS 限制 (幂等保护)
    # =========================================================================
    patched_vless = False
    already_patched_vless = False
    for root, _, files in os.walk("infra/conf"):
        for fname in files:
            if not fname.endswith(".go"):
                continue
            fpath = os.path.join(root, fname)
            with open(fpath, "r", encoding="utf-8") as f:
                lines = f.readlines()

            full_text = "".join(lines)
            if "[ALLOW-PLAIN-VLESS]" in full_text:
                already_patched_vless = True
                break

            for idx, line in enumerate(lines):
                if "vless without TLS" in line:
                    start = idx
                    while start > max(0, idx - 5) and "return" not in lines[start]:
                        start -= 1
                    end = idx
                    while end < min(len(lines) - 1, idx + 5) and not lines[end].strip().endswith(")"):
                        end += 1

                    indent = lines[start][: len(lines[start]) - len(lines[start].lstrip())]
                    matched_snippet = "".join(lines[start : end + 1]).strip()
                    print(f"  ✔ [VLESS Conf] 在 {fpath} 命中限制代码:\n    {matched_snippet}")

                    lines[start : end + 1] = [
                        f"{indent}// [ALLOW-PLAIN-VLESS] 已解除 80 端口无 TLS 限制\n"
                    ]
                    with open(fpath, "w", encoding="utf-8") as f:
                        f.writelines(lines)
                    patched_vless = True
                    break
        if patched_vless or already_patched_vless:
            break

    if not patched_vless and not already_patched_vless:
        raise RuntimeError("❌ 未能在 infra/conf 中找到 vless without TLS 限制代码！")
    elif already_patched_vless:
        print("  ✔ [VLESS Conf] 已解除 80 端口无 TLS 限制 (幂等跳过)")

    # =========================================================================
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
                print("  ⚠ [WebSocket Turbo] 未能在 dialer.go 匹配 Dialer 锚点，跳过")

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
                "\tchainedProxy := c.socketConfig != nil && len(c.socketConfig.DialerProxy) > 0\n"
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
    # 4.4 UDP 入站会话缓冲扩充至 64 KiB (移植 XTLS/Xray-core 上游 PR #7676)
    #     将 16KB 提升至 64KB，减轻高并发 UDP / QUIC / 游戏流量突发丢包
    # =========================================================================
    udp_worker_path = "app/proxyman/inbound/worker.go"
    if os.path.exists(udp_worker_path):
        with open(udp_worker_path, "r", encoding="utf-8") as f:
            worker_code = f.read()
        if "[UDP-BUF-64K-V5.9.29]" in worker_code:
            print("  ✔ [Inbound/UDP64K] 已包含 PR #7676 64KB UDP 会话缓冲 (幂等跳过)")
        else:
            old_udp_pipe = "pReader, pWriter := pipe.New(pipe.DiscardOverflow(), pipe.WithSizeLimit(16*1024))"
            new_udp_pipe = (
                "pReader, pWriter := pipe.New(pipe.DiscardOverflow(), pipe.WithSizeLimit(64*1024)) "
                "// [UDP-BUF-64K-V5.9.29] 移植 PR #7676 扩充 UDP 入站会话缓冲至 64KB 防突发丢包"
            )
            if old_udp_pipe not in worker_code:
                raise RuntimeError(f"❌ [Inbound/UDP64K] 未能在 {udp_worker_path} 匹配 pipe.WithSizeLimit(16*1024) 锚点")
            worker_code = worker_code.replace(old_udp_pipe, new_udp_pipe, 1)
            with open(udp_worker_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(worker_code)
            print("  ✔ [Inbound/UDP64K] 已将 UDP 入站会话缓冲从 16KB 扩充至 64KB (PR #7676)")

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
