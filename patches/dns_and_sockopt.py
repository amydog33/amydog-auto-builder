import hashlib
import os

from .common import checked_rewrite, install_go_file, pinned_section, write_text_transaction


def _patch_dns_sorter(path):
    with open(path, encoding="utf-8") as f:
        code = f.read()
    start = "func (s *DNS) sortClients("
    end = "func logDecision("
    clients = "\tclients                []*Client\n"
    plan = "\tclientPlan             dnsClientPlan\n"
    if plan not in code:
        if code.count(start) != 1 or code.count(end) != 1 or code.count(clients) != 1:
            raise RuntimeError(f"[DNS/Sort] {path} 缺少唯一的 DNS 客户端或排序函数锚点")
        # Match the complete, LF-normalized function up to (but excluding)
        # logDecision. Never silently replace a modified upstream policy.
        a, b = code.index(start), code.index(end)
        known_sorters = {
            "e7b8aeeffbee34e6b3cb1ca8925b23e58c725a8f22f0d8ba7dc8d717baa0559a": "sort",    # v26.11.9 / v26.12.22
            "e2431d5993559711798b2a2f0dc5f7f32fe5d6524e1df0adec7c9d94c4d38a4b": "sort",    # V5.9.71
            "5d91e09b14a772a773e902d668c33329cb6559f5ba3ea822061acd398161275e": "slices",  # V5.9.72
        }
        digest = hashlib.sha256(code[a:b].encode()).hexdigest()
        sorter = known_sorters.get(digest)
        imports = f'\t"fmt"\n\t"{sorter}"\n'
        if not sorter or code.count(imports) != 1:
            raise RuntimeError(f"[DNS/Sort] {path} 排序逻辑或导入已变化，请核对上游版本 ({digest})")
        code = (code[:a] + code[b:]).replace(imports, "", 1).replace(clients, clients + plan, 1)
    elif code.count(clients + plan) != 1 or start in code or code.count(end) != 1:
        raise RuntimeError(f"[DNS/Sort] {path} DNS 补丁不完整，请使用干净的上游源码")

    for name in ("zz_dns_dedup.go", "zz_dns_dedup_test.go"):
        install_go_file(f"app_dns/{name}", os.path.join(os.path.dirname(path), name))
    write_text_transaction({path: code})


def patch_dns_and_wg_domain_v585():
    # A) app/dns/nameserver_udp.go: UDP DNS 500ms / 1200ms 自动补发（正常 ~300ms 返回零额外包，丢包 0.5s 触发补发自愈，不再等 4s 回退国内污染 DNS）
    udp_dns_path = os.path.join("app", "dns", "nameserver_udp.go")
    if os.path.exists(udp_dns_path):
        with open(udp_dns_path, "r", encoding="utf-8") as f:
            ucode = f.read()
        if "[WG-DNS-RETRY-V5.9.8]" in ucode:
            print(f"  ✔ [WARP/DNS-V5.9.8] {udp_dns_path} 已包含 UDP DNS 补发与重复回包去重 (幂等跳过)")
        else:
            dns_repls = [
                (
                    "\trequests        map[uint16]*udpDnsRequest\n",
                    "\trequests        map[uint16]*udpDnsRequest\n\trecentDone      map[uint16]time.Time\n",
                ),
                (
                    "\t\trequests:        make(map[uint16]*udpDnsRequest),\n",
                    "\t\trequests:        make(map[uint16]*udpDnsRequest),\n\t\trecentDone:      make(map[uint16]time.Time),\n",
                ),
                (
                    "\tif len(s.requests) == 0 {\n\t\treturn errors.New(s.Name(), \" nothing to do. stopping...\")\n\t}",
                    "\tfor id, exp := range s.recentDone {\n"
                    "\t\tif exp.Before(now) {\n"
                    "\t\t\tdelete(s.recentDone, id)\n"
                    "\t\t}\n"
                    "\t}\n"
                    "\tif len(s.requests) == 0 && len(s.recentDone) == 0 {\n"
                    "\t\treturn errors.New(s.Name(), \" nothing to do. stopping...\")\n"
                    "\t}",
                ),
                (
                    "\treq, ok := s.requests[id]\n"
                    "\tif ok {\n"
                    "\t\t// remove the pending request\n"
                    "\t\tdelete(s.requests, id)\n"
                    "\t}\n"
                    "\ts.Unlock()\n"
                    "\tif !ok {\n",
                    "\treq, ok := s.requests[id]\n"
                    "\tif ok {\n"
                    "\t\t// remove the pending request and keep 15s dedup window for retry replies\n"
                    "\t\tdelete(s.requests, id)\n"
                    "\t\tif s.recentDone == nil {\n"
                    "\t\t\ts.recentDone = make(map[uint16]time.Time)\n"
                    "\t\t}\n"
                    "\t\ts.recentDone[id] = time.Now().Add(15 * time.Second)\n"
                    "\t} else if exp, done := s.recentDone[id]; done && !exp.Before(time.Now()) {\n"
                    "\t\ts.Unlock()\n"
                    "\t\treturn\n"
                    "\t}\n"
                    "\ts.Unlock()\n"
                    "\tif !ok {\n",
                ),
                (
                    "\treq.expire = time.Now().Add(time.Second * 8)\n\ts.requests[id] = req",
                    "\treq.expire = time.Now().Add(time.Second * 4)\n\tdelete(s.recentDone, id)\n\ts.requests[id] = req",
                ),
                (
                    "\t\ts.udpServer.Dispatch(toDnsContext(ctx, s.address.String()), *s.address, b)",
                    "\t\t// [WG-DNS-RETRY-V5.9.8] [WG-DNS-RETRY-V5.8.5] UDP DNS 丢包 500ms/1200ms 自动补发 + 15s 重复回包去重\n"
                    "\t\tretryMsg := req.msg\n"
                    "\t\treqID := req.msg.ID\n"
                    "\t\ts.udpServer.Dispatch(toDnsContext(ctx, s.address.String()), *s.address, b)\n"
                    "\t\tgo func(qctx context.Context, id uint16, msg *dnsmessage.Message) {\n"
                    "\t\t\tfor _, wait := range [...]time.Duration{500 * time.Millisecond, 700 * time.Millisecond} {\n"
                    "\t\t\t\tt := time.NewTimer(wait)\n"
                    "\t\t\t\tselect {\n"
                    "\t\t\t\tcase <-qctx.Done():\n"
                    "\t\t\t\t\tt.Stop()\n"
                    "\t\t\t\t\treturn\n"
                    "\t\t\t\tcase <-t.C:\n"
                    "\t\t\t\t}\n"
                    "\t\t\t\ts.RLock()\n"
                    "\t\t\t\t_, pending := s.requests[id]\n"
                    "\t\t\t\ts.RUnlock()\n"
                    "\t\t\t\tif !pending {\n"
                    "\t\t\t\t\treturn\n"
                    "\t\t\t\t}\n"
                    "\t\t\t\tif rb, perr := dns.PackMessage(msg); perr == nil {\n"
                    "\t\t\t\t\ts.udpServer.Dispatch(toDnsContext(qctx, s.address.String()), *s.address, rb)\n"
                    "\t\t\t\t}\n"
                    "\t\t\t}\n"
                    "\t\t}(ctx, reqID, retryMsg)",
                ),
            ]
            for idx, (old_u, new_u) in enumerate(dns_repls, 1):
                if old_u not in ucode:
                    raise RuntimeError(f"❌ [WARP/DNS-V5.9.8] 未能在 {udp_dns_path} 匹配第 {idx} 处锚点")
                ucode = ucode.replace(old_u, new_u, 1)
            with open(udp_dns_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(ucode)
            print(f"  ✔ [WARP/DNS-V5.9.8] 已为 {udp_dns_path} 注入 UDP DNS 500ms/1200ms 补发 + 15s 重复回包去重")

    # B) v26.12.22 owns the shared bind context. Keep its cancellation and restoration.
    wg_client_path = os.path.join("proxy", "wireguard", "client.go")
    if os.path.exists(wg_client_path):
        with open(wg_client_path, "r", encoding="utf-8") as f:
            ccode = f.read()
        if "[WG-CLIENT-V5.9.25]" in ccode:
            print(f"  ✔ [WARP/Client-V5.9.25] {wg_client_path} 已包含 V5.9.25 完整补丁 (幂等跳过)")
        else:
            old_proc = "// Process implements proxy.Outbound.Process.\nfunc (h *Handler) Process("
            new_proc = (
                "// [WG-CLIENT-V5.9.5] PreserveTargetDomain 通知 outbound/handler 为 WireGuard TCP 保留域名，激活 netstack.go 4-IP Happy Eyeballs\n"
                "func (*Handler) PreserveTargetDomain() bool { return true }\n\n"
                "// Process implements proxy.Outbound.Process.\nfunc (h *Handler) Process("
            )
            old_dial = (
                "\t\tif sessionPolicy.Timeouts.Handshake != 0 {\n"
                "\t\t\ttimeoutCtx, timeoutCancel := context.WithTimeout(ctx, sessionPolicy.Timeouts.Handshake)\n"
                "\t\t\tconn, err = h.tnet.DialContext(timeoutCtx, \"tcp\", ob.Target.NetAddr())\n"
                "\t\t\ttimeoutCancel()\n"
                "\t\t}"
            )
            new_dial = (
                "\t\tif sessionPolicy.Timeouts.Handshake != 0 {\n"
                "\t\t\tdialTimeout := sessionPolicy.Timeouts.Handshake\n"
                "\t\t\tif dialTimeout < 12*time.Second {\n"
                "\t\t\t\tdialTimeout = 12 * time.Second\n"
                "\t\t\t}\n"
                "\t\t\ttimeoutCtx, timeoutCancel := context.WithTimeout(ctx, dialTimeout)\n"
                "\t\t\tconn, err = h.tnet.DialContext(timeoutCtx, \"tcp\", ob.Target.NetAddr())\n"
                "\t\t\ttimeoutCancel()\n"
                "\t\t}"
            )
            old_udp_dial = '\t\tconn, err := h.tnet.Dial("udp", ob.Target.NetAddr())'
            new_udp_dial = '\t\tconn, err := h.tnet.DialContext(ctx, "udp", ob.Target.NetAddr()) // [WG-CLIENT-V5.9.7]'
            old_reserved = "\tbind.reserved = conf.Reserved"
            new_reserved = "\tbind.reserved = conf.Reserved\n\tbind.SetFinalMask(streamSettings.FinalMask.HasMasks()) // [WG-CLIENT-V5.9.25] 同步外层 FinalMask 状态"
            old_pcc = (
                "func (c *PacketCounterConnection) WriteTo(p []byte, addr net.Addr) (n int, err error) {\n"
                "\tn, err = c.PacketConn.WriteTo(p, addr)\n"
                "\tif err == nil && c.WriteCounter != nil {\n"
                "\t\tc.WriteCounter.Add(int64(n))\n"
                "\t}\n"
                "\treturn\n"
                "}"
            )
            pcc_unwrap_methods = (
                "\n\n// [WG-PCC-UNWRAP-V5.9.62] 允许 bind.go/tx_batch_linux.go 穿透统计包装层直调 *net.UDPConn 批收发，并精确补记流量计数\n"
                "func (c *PacketCounterConnection) UnwrapUDPConn() *net.UDPConn {\n"
                "\tif uc, ok := c.PacketConn.(*net.UDPConn); ok {\n"
                "\t\treturn uc\n"
                "\t}\n"
                "\treturn nil\n"
                "}\n\n"
                "func (c *PacketCounterConnection) AddReadBytes(n int64) {\n"
                "\tif n > 0 && c.ReadCounter != nil {\n"
                "\t\tc.ReadCounter.Add(n)\n"
                "\t}\n"
                "}\n\n"
                "func (c *PacketCounterConnection) AddWriteBytes(n int64) {\n"
                "\tif n > 0 && c.WriteCounter != nil {\n"
                "\t\tc.WriteCounter.Add(n)\n"
                "\t}\n"
                "}"
            )
            new_pcc = (
                old_pcc
                + "\n\nfunc (c *PacketCounterConnection) SetReadBuffer(bytes int) error {\n"
                + "\ttype rbufSetter interface{ SetReadBuffer(int) error }\n"
                + "\tif s, ok := c.PacketConn.(rbufSetter); ok {\n"
                + "\t\treturn s.SetReadBuffer(bytes)\n"
                + "\t}\n"
                + "\treturn nil\n"
                + "}\n\n"
                + "func (c *PacketCounterConnection) SetWriteBuffer(bytes int) error {\n"
                + "\ttype wbufSetter interface{ SetWriteBuffer(int) error }\n"
                + "\tif s, ok := c.PacketConn.(wbufSetter); ok {\n"
                + "\t\treturn s.SetWriteBuffer(bytes)\n"
                + "\t}\n"
                + "\treturn nil\n"
                + "}"
                + pcc_unwrap_methods
            )
            old_cache = pinned_section(ccode, "type entry struct {", "type blockup struct {",
                                       "1b575c93c3c3ae509e12b88d704d59d3f9366268c3813fe85087480a73f9649d")
            timer = "\ttimer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)"
            pairs = [(old_proc, new_proc), (old_dial, new_dial), (old_udp_dial, new_udp_dial),
                     ('h.tnet.Dial("tcp", ob.Target.NetAddr())', 'h.tnet.DialContext(ctx, "tcp", ob.Target.NetAddr())'),
                     (timer, timer + "\n\tdefer timer.SetTimeout(0) // release the inactivity timer on early dial failure too"),
                     (old_cache, "// WireGuard DNS cache and shared lookups live in zz_wg_resolve.go.\n"),
                     (old_reserved, new_reserved), (old_pcc, new_pcc)]
            write_text_transaction({wg_client_path: checked_rewrite(wg_client_path, pairs)})

    # C) Only preserve domains on TCP when the outbound explicitly opts in.
    path = "app/proxyman/outbound/handler.go"
    before = "\t\tif session.SkipDNSResolveFromContext(ctx) {"
    after = (
        "\t\tpreserver, ok := h.Proxy.(interface{ PreserveTargetDomain() bool })\n"
        "\t\tif session.SkipDNSResolveFromContext(ctx) || (ok && ob.Target.Network == net.Network_TCP && preserver.PreserveTargetDomain()) {"
    )
    write_text_transaction({path: checked_rewrite(path, [(before, after)])})

    # D) DNS 客户端去重与回退策略在独立 Go 文件中维护。
    dns_go_path = os.path.join("app", "dns", "dns.go")
    if os.path.exists(dns_go_path):
        _patch_dns_sorter(dns_go_path)
        print("  ✔ [DNS/Sort-V5.9.73] 已安装按实例去重、回退顺序与按需调试日志")

    # E) Keep upstream DoChan, server lifecycle cancellation and background refresh.
    path = "app/dns/nameserver_cached.go"
    stale = "if cache.serveStale && (cache.serveExpiredTTL == 0 || cache.serveExpiredTTL < ttl) {"
    positive = (
        "if (cache.serveStale && (cache.serveExpiredTTL == 0 || cache.serveExpiredTTL < ttl)) ||\n"
        "\t\t\t\t\t(!cache.serveStale && err == nil && len(ips) > 0 && ttl > -86400) {"
    )
    timeout = "sharedCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)"
    write_text_transaction({path: checked_rewrite(path, [
        (stale, positive), (timeout, timeout.replace("8*time.Second", "2600*time.Millisecond")),
    ])})
    install_go_file("app_dns/zz_dns_cache_test.go", "app/dns/zz_dns_cache_test.go")
    install_go_file("app_dns/zz_dns_loopback_test.go", "app/dns/zz_dns_loopback_test.go")
    _patch_race_dial()


def _patch_race_dial():
    # v26.12.22 moved TcpRaceDial into dialer.go. Check the entire function before moving it out.
    path = "transport/internet/dialer.go"
    with open(path, encoding="utf-8") as f:
        code = f.read()
    start = "func TcpRaceDial("
    before = '\t\t} else if sockopt.HappyEyeballs == nil || sockopt.HappyEyeballs.TryDelayMs == 0 || sockopt.HappyEyeballs.MaxConcurrentTry == 0 || len(ips) < 2 || len(sockopt.DialerProxy) > 0 || dest.Network != net.Network_TCP {'
    after = '\t\t// [HE-AUTO-V5.9.22] 解析出多 IP 时即使未配置 HappyEyeballs JSON 也自动触发 120ms/4 并发 RFC 8305 竞速，避免单 IP 随机踩中黑洞/卡死 IPv6\n\t\t} else if len(ips) < 2 || len(sockopt.DialerProxy) > 0 || dest.Network != net.Network_TCP {'
    if code.count(start) == 1:
        a = code.index(start)
        b = code.index("\n}", a) + 2
        if hashlib.sha256(code[a:b].encode()).hexdigest() != "0aa22e7223a3335676ef7e535247bdcb638e0ffe75a1fa1eb828088b11dd905e":
            raise RuntimeError(f"{path}: unknown upstream TcpRaceDial")
        if code.count(before) != 1 or code.count('\t"time"\n') != 1 or after in code:
            raise RuntimeError(f"{path}: unexpected Happy Eyeballs dispatch or imports")
        code = (code[:a] + code[b:].lstrip("\n")).replace(before, after, 1).replace('\t"time"\n', "", 1)
    elif start in code or code.count(after) != 1 or before in code:
        raise RuntimeError(f"{path}: incomplete Happy Eyeballs patch")
    for name in ("zz_happy_eyeballs.go", "zz_happy_eyeballs_test.go"):
        install_go_file("internet/" + name, "transport/internet/" + name)
    write_text_transaction({path: code})


def patch_wg_sockopt_v595():
    # [WG-V5.9.46] 全平台出站 UDP Socket 创建即直设 7MB 收发缓冲（借鉴 mihomo/wireguard-go），消除高频突发丢包
    so_path = os.path.join("transport", "internet", "sockopt_windows.go")
    if os.path.exists(so_path):
        with open(so_path, "r", encoding="utf-8") as f:
            scode = f.read()
        if "[WG-SOCKOPT-V5.9.5]" in scode:
            print(f"  ✔ [WARP/Sockopt-V5.9.46] {so_path} 已包含 7MB UDP 缓冲注入 (幂等跳过)")
        else:
            anchor = "func applyOutboundSocketOptions(network string, address string, fd uintptr, config *SocketConfig) error {"
            if anchor in scode:
                inject = (
                    anchor
                    + "\n\tif isUDPSocket(network) {\n"
                    + "\t\t// [WG-SOCKOPT-V5.9.5] Force 7MB Winsock UDP buffer at socket creation\n"
                    + "\t\t_ = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 7*1024*1024)\n"
                    + "\t\t_ = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 7*1024*1024)\n"
                    + "\t}"
                )
                scode = scode.replace(anchor, inject, 1)
                with open(so_path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(scode)
                print(f"  ✔ [WARP/Sockopt-V5.9.46] 已为 {so_path} 注入出站 UDP 7MB Winsock 缓冲")

    # 借鉴 mihomo/wireguard-go 实践: Linux 出站 UDP 设置 7MB 缓冲，消除高频突发丢包
    so_linux_path = os.path.join("transport", "internet", "sockopt_linux.go")
    if os.path.exists(so_linux_path):
        with open(so_linux_path, "r", encoding="utf-8") as f:
            lcode = f.read()
        if "[WG-SOCKOPT-V5.9.5]" in lcode:
            print(f"  ✔ [WARP/Sockopt-Linux] {so_linux_path} 已包含 7MB UDP 缓冲注入 (幂等跳过)")
        else:
            anchor = "func applyOutboundSocketOptions(network string, address string, fd uintptr, config *SocketConfig) error {"
            if anchor in lcode:
                linject = (
                    anchor
                    + "\n\tif network == \"udp\" || network == \"udp4\" || network == \"udp6\" {\n"
                    + "\t\t// [WG-SOCKOPT-V5.9.5] Force 7MB Linux UDP socket buffer\n"
                    + "\t\t_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 7*1024*1024)\n"
                    + "\t\t_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 7*1024*1024)\n"
                    + "\t}"
                )
                lcode = lcode.replace(anchor, linject, 1)
                with open(so_linux_path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(lcode)
                print(f"  ✔ [WARP/Sockopt-Linux] 已为 {so_linux_path} 注入出站 UDP 7MB 缓冲")

    # 借鉴 mihomo/wireguard-go 实践: Darwin 出站 UDP 设置 7MB 缓冲
    so_darwin_path = os.path.join("transport", "internet", "sockopt_darwin.go")
    if os.path.exists(so_darwin_path):
        with open(so_darwin_path, "r", encoding="utf-8") as f:
            dcode = f.read()
        if "[WG-SOCKOPT-V5.9.5]" in dcode:
            print(f"  ✔ [WARP/Sockopt-Darwin] {so_darwin_path} 已包含 7MB UDP 缓冲注入 (幂等跳过)")
        else:
            anchor = "func applyOutboundSocketOptions(network string, address string, fd uintptr, config *SocketConfig) error {"
            if anchor in dcode:
                dinject = (
                    anchor
                    + "\n\tif network == \"udp\" || network == \"udp4\" || network == \"udp6\" {\n"
                    + "\t\t// [WG-SOCKOPT-V5.9.5] Force 7MB Darwin UDP socket buffer\n"
                    + "\t\t_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 7*1024*1024)\n"
                    + "\t\t_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 7*1024*1024)\n"
                    + "\t}"
                )
                dcode = dcode.replace(anchor, dinject, 1)
                with open(so_darwin_path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(dcode)
                print(f"  ✔ [WARP/Sockopt-Darwin] 已为 {so_darwin_path} 注入出站 UDP 7MB 缓冲")
