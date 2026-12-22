import os

from .common import install_go_file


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

    # B) proxy/wireguard/client.go: PreserveTargetDomain + 8s 建连保底 + bind.ctx 生命周期隔离 + Stats 4MB UDP Buffer 透传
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
            old_setctx = "\th.bind.SetCtx(ctx)"
            new_setctx = "\th.bind.SetCtx(context.WithoutCancel(ctx)) // [WG-CLIENT-V5.9.5] 防止单条请求取消污染共享 bind 生命周期"
            old_reserved = "\tbind.reserved = conf.Reserved"
            new_reserved = "\tbind.reserved = conf.Reserved\n\tbind.SetFinalMask(streamSettings.FinalMask != nil) // [WG-CLIENT-V5.9.25] 同步外层 FinalMask 状态"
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
            pcc_wbuf_tail = (
                "func (c *PacketCounterConnection) SetWriteBuffer(bytes int) error {\n"
                "\ttype wbufSetter interface{ SetWriteBuffer(int) error }\n"
                "\tif s, ok := c.PacketConn.(wbufSetter); ok {\n"
                "\t\treturn s.SetWriteBuffer(bytes)\n"
                "\t}\n"
                "\treturn nil\n"
                "}"
            )
            if "[WG-CLIENT-V5.9.5]" in ccode:
                if "SetFinalMask(" not in ccode:
                    if old_reserved not in ccode:
                        raise RuntimeError(f"❌ [WARP/Client-V5.9.25] 未能在 {wg_client_path} 匹配 bind.reserved 锚点")
                    ccode = ccode.replace(old_reserved, new_reserved, 1)
                if "UnwrapUDPConn()" not in ccode:
                    if pcc_wbuf_tail in ccode:
                        ccode = ccode.replace(pcc_wbuf_tail, pcc_wbuf_tail + pcc_unwrap_methods, 1)
                    elif old_pcc in ccode:
                        ccode = ccode.replace(old_pcc, old_pcc + pcc_unwrap_methods, 1)
                    else:
                        raise RuntimeError(f"❌ [WARP/Client-V5.9.62] 未能在 {wg_client_path} 匹配 PacketCounterConnection 锚点")
            else:
                if old_proc not in ccode or old_dial not in ccode or old_udp_dial not in ccode or old_setctx not in ccode or old_reserved not in ccode or old_pcc not in ccode:
                    raise RuntimeError(f"❌ [WARP/Client-V5.9.25] 未能在 {wg_client_path} 匹配锚点")
                ccode = (
                    ccode.replace(old_proc, new_proc, 1)
                    .replace(old_dial, new_dial, 1)
                    .replace(old_udp_dial, new_udp_dial, 1)
                    .replace(old_setctx, new_setctx, 1)
                    .replace(old_reserved, new_reserved, 1)
                    .replace(old_pcc, new_pcc, 1)
                )
            with open(wg_client_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(ccode)
            print(f"  ✔ [WARP/Client-V5.9.62] 已为 {wg_client_path} 启用 PreserveTargetDomain、bind.ctx 隔离、FinalMask 同步、UDP Buffer 与 PacketCounterConnection 批收发透传")

    # C) app/proxyman/outbound/handler.go: 仅对实现 PreserveTargetDomain() 的 WireGuard TCP 跳过单 IP 随机预解析
    ob_path = os.path.join("app", "proxyman", "outbound", "handler.go")
    if os.path.exists(ob_path):
        with open(ob_path, "r", encoding="utf-8") as f:
            ocode = f.read()
        if "[WG-PRESERVE-DOMAIN-V5.8.5]" in ocode:
            print(f"  ✔ [WARP/Outbound-V5.8.5] {ob_path} 已包含 WireGuard TCP 域名透传 (幂等跳过)")
        else:
            old_skip_main = "\t\tif session.SkipDNSResolveFromContext(ctx) {"
            old_skip_rel = "\tif h.senderSettings != nil && h.senderSettings.TargetStrategy.HasStrategy() && ob.Target.Address.Family().IsDomain()"
            if old_skip_main in ocode:
                ocode = ocode.replace(
                    old_skip_main,
                    "\t\t// [WG-PRESERVE-DOMAIN-V5.8.5] 仅对 WireGuard TCP 跳过单 IP 随机预解析，让 netstack.go 4-IP Happy Eyeballs 真正接管\n"
                    "\t\t_, wgPreserve := h.proxy.(interface{ PreserveTargetDomain() bool })\n"
                    "\t\tif session.SkipDNSResolveFromContext(ctx) || (wgPreserve && ob.Target.Network == net.Network_TCP) {",
                    1,
                )
            elif old_skip_rel in ocode:
                ocode = ocode.replace(
                    old_skip_rel,
                    "\t// [WG-PRESERVE-DOMAIN-V5.8.5] 仅对 WireGuard TCP 跳过单 IP 随机预解析，让 netstack.go 4-IP Happy Eyeballs 真正接管\n"
                    "\t_, wgPreserve := h.proxy.(interface{ PreserveTargetDomain() bool })\n"
                    "\tif !(wgPreserve && ob.Target.Network == net.Network_TCP) && h.senderSettings != nil && h.senderSettings.TargetStrategy.HasStrategy() && ob.Target.Address.Family().IsDomain()",
                    1,
                )
            else:
                raise RuntimeError(f"❌ [WARP/Outbound-V5.8.5] 未能在 {ob_path} 匹配 TargetStrategy/SkipDNSResolve 锚点")
            with open(ob_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(ocode)
            print(f"  ✔ [WARP/Outbound-V5.8.5] 已为 {ob_path} 激活 WireGuard TCP 域名透传")

    # D) app/dns/dns.go: DNS 客户端去重 (仅针对无 expectedIPs/unexpectedIPs 过滤差异的同地址服务器，消除多规则命中重复发包) + 命中无过滤专属规则默认阻断回退 (防 GFW 投毒与国内泄漏，同时完整兼容 TestMultiMatchPrioritizedDomain)
    dns_go_path = os.path.join("app", "dns", "dns.go")
    if os.path.exists(dns_go_path):
        with open(dns_go_path, "r", encoding="utf-8") as f:
            dcode = f.read()
        if "[DNS-ANTI-POISON-V5.9.26]" in dcode:
            print(f"  ✔ [DNS/AntiPoison-V5.9.26] {dns_go_path} 已包含 DNS 去重与防投毒防泄漏补丁 (幂等跳过)")
        else:
            old_sort = (
                "func (s *DNS) sortClients(domain string) []*Client {\n"
                "\tclients := make([]*Client, 0, len(s.clients))\n"
                "\tclientUsed := make([]bool, len(s.clients))\n"
                "\tclientNames := make([]string, 0, len(s.clients))\n"
                "\tdomainRules := []string{}\n\n"
                "\t// Priority domain matching\n"
                "\thasMatch := false\n"
                "\tif s.domainMatcher != nil {\n"
                "\t\tmatchSlice := s.domainMatcher.Match(strings.ToLower(domain))\n"
                "\t\tsort.Slice(matchSlice, func(i, j int) bool {\n"
                "\t\t\treturn matchSlice[i] < matchSlice[j]\n"
                "\t\t})\n"
                "\t\tfor _, match := range matchSlice {\n"
                "\t\t\tinfo := s.matcherInfos[match]\n"
                "\t\t\tclient := s.clients[info.clientIdx]\n"
                "\t\t\tdomainRule := info.domainRule\n"
                '\t\t\tdomainRules = append(domainRules, fmt.Sprintf("%s(DNS idx:%d)", domainRule, info.clientIdx))\n'
                "\t\t\tif clientUsed[info.clientIdx] {\n"
                "\t\t\t\tcontinue\n"
                "\t\t\t}\n"
                "\t\t\tclientUsed[info.clientIdx] = true\n"
                "\t\t\tclients = append(clients, client)\n"
                "\t\t\tclientNames = append(clientNames, client.Name())\n"
                "\t\t\thasMatch = true\n"
                "\t\t\tif client.finalQuery {\n"
                "\t\t\t\tlogDecision(s.ctx, domain, domainRules, clientNames)\n"
                "\t\t\t\treturn clients\n"
                "\t\t\t}\n"
                "\t\t}\n"
                "\t}\n\n"
                "\tif !(s.disableFallback || s.disableFallbackIfMatch && hasMatch) {\n"
                "\t\t// Default round-robin query\n"
                "\t\tfor idx, client := range s.clients {\n"
                "\t\t\tif clientUsed[idx] || client.skipFallback {\n"
                "\t\t\t\tcontinue\n"
                "\t\t\t}\n"
                "\t\t\tclientUsed[idx] = true\n"
                "\t\t\tclients = append(clients, client)\n"
                "\t\t\tclientNames = append(clientNames, client.Name())\n"
                "\t\t\tif client.finalQuery {\n"
                "\t\t\t\tlogDecision(s.ctx, domain, domainRules, clientNames)\n"
                "\t\t\t\treturn clients\n"
                "\t\t\t}\n"
                "\t\t}\n"
                "\t}"
            )
            new_sort = (
                "func (s *DNS) sortClients(domain string) []*Client {\n"
                "\tclients := make([]*Client, 0, len(s.clients))\n"
                "\tclientUsed := make([]bool, len(s.clients))\n"
                "\ttype dnsClientDedupKey struct {\n"
                "\t\tname, tag string\n"
                "\t\tfinalQuery, checkSystem bool\n"
                "\t\thasIPOption, ipv4, ipv6, fake bool\n"
                "\t}\n"
                "\t// [DNS-ANTI-POISON-V5.9.26] [DNS-DE-DUP-KEY-V5.9.71] Keep the common single-key case allocation-free; grow a pre-sized set only when a distinct key appears.\n"
                "\tvar nameUsed map[dnsClientDedupKey]struct{}\n"
                "\tvar firstDedupKey dnsClientDedupKey\n"
                "\thasDedupKey := false\n"
                "\tdnsDedupKey := func(c *Client) dnsClientDedupKey {\n"
                "\t\tkey := dnsClientDedupKey{name: c.Name(), tag: c.tag, finalQuery: c.finalQuery, checkSystem: c.checkSystem}\n"
                "\t\tif c.ipOption != nil {\n"
                "\t\t\tkey.hasIPOption = true\n"
                "\t\t\tkey.ipv4 = c.ipOption.IPv4Enable\n"
                "\t\t\tkey.ipv6 = c.ipOption.IPv6Enable\n"
                "\t\t\tkey.fake = c.ipOption.FakeEnable\n"
                "\t\t}\n"
                "\t\treturn key\n"
                "\t}\n"
                "\tclientNames := make([]string, 0, len(s.clients))\n"
                "\tdomainRules := []string{}\n"
                "\n"
                "\t// Priority domain matching\n"
                "\thasMatch := false\n"
                "\tmatchedUnfiltered := false\n"
                "\tif s.domainMatcher != nil {\n"
                "\t\tmatchSlice := s.domainMatcher.Match(strings.ToLower(domain))\n"
                "\t\tsort.Slice(matchSlice, func(i, j int) bool {\n"
                "\t\t\treturn matchSlice[i] < matchSlice[j]\n"
                "\t\t})\n"
                "\t\tfor _, match := range matchSlice {\n"
                "\t\t\tinfo := s.matcherInfos[match]\n"
                "\t\t\tclient := s.clients[info.clientIdx]\n"
                "\t\t\tdomainRule := info.domainRule\n"
                "\t\t\tdomainRules = append(domainRules, fmt.Sprintf(\"%s(DNS idx:%d)\", domainRule, info.clientIdx))\n"
                "\t\t\tunfiltered := client.expectedIPs == nil && client.unexpectedIPs == nil\n"
                "\t\t\tdedupKey := dnsDedupKey(client)\n"
                "\t\t\tduplicate := false\n"
                "\t\t\tif unfiltered {\n"
                "\t\t\t\tif nameUsed != nil {\n"
                "\t\t\t\t\t_, duplicate = nameUsed[dedupKey]\n"
                "\t\t\t\t} else {\n"
                "\t\t\t\t\tduplicate = hasDedupKey && firstDedupKey == dedupKey\n"
                "\t\t\t\t}\n"
                "\t\t\t}\n"
                "\t\t\tif clientUsed[info.clientIdx] || duplicate {\n"
                "\t\t\t\tcontinue\n"
                "\t\t\t}\n"
                "\t\t\tclientUsed[info.clientIdx] = true\n"
                "\t\t\tif unfiltered {\n"
                "\t\t\t\tif nameUsed != nil {\n"
                "\t\t\t\t\tnameUsed[dedupKey] = struct{}{}\n"
                "\t\t\t\t} else if !hasDedupKey {\n"
                "\t\t\t\t\tfirstDedupKey, hasDedupKey = dedupKey, true\n"
                "\t\t\t\t} else if firstDedupKey != dedupKey {\n"
                "\t\t\t\t\tnameUsed = make(map[dnsClientDedupKey]struct{}, len(s.clients))\n"
                "\t\t\t\t\tnameUsed[firstDedupKey] = struct{}{}\n"
                "\t\t\t\t\tnameUsed[dedupKey] = struct{}{}\n"
                "\t\t\t\t}\n"
                "\t\t\t\tmatchedUnfiltered = true\n"
                "\t\t\t}\n"
                "\t\t\tclients = append(clients, client)\n"
                "\t\t\tclientNames = append(clientNames, client.Name())\n"
                "\t\t\thasMatch = true\n"
                "\t\t\tif client.finalQuery {\n"
                "\t\t\t\tlogDecision(s.ctx, domain, domainRules, clientNames)\n"
                "\t\t\t\treturn clients\n"
                "\t\t\t}\n"
                "\t\t}\n"
                "\t}\n"
                "\n"
                "\t// [DNS-ANTI-POISON-V5.9.20] 命中无 IP 过滤的专属 DNS 时默认阻断回退至国内 DNS，同时保留 expectedIPs 测试场景的回退链\n"
                "\tif !(s.disableFallback || matchedUnfiltered || (s.disableFallbackIfMatch && hasMatch)) {\n"
                "\t\t// Default round-robin query\n"
                "\t\tfor idx, client := range s.clients {\n"
                "\t\t\tunfiltered := client.expectedIPs == nil && client.unexpectedIPs == nil\n"
                "\t\t\tdedupKey := dnsDedupKey(client)\n"
                "\t\t\tduplicate := false\n"
                "\t\t\tif unfiltered {\n"
                "\t\t\t\tif nameUsed != nil {\n"
                "\t\t\t\t\t_, duplicate = nameUsed[dedupKey]\n"
                "\t\t\t\t} else {\n"
                "\t\t\t\t\tduplicate = hasDedupKey && firstDedupKey == dedupKey\n"
                "\t\t\t\t}\n"
                "\t\t\t}\n"
                "\t\t\tif clientUsed[idx] || duplicate || client.skipFallback {\n"
                "\t\t\t\tcontinue\n"
                "\t\t\t}\n"
                "\t\t\tclientUsed[idx] = true\n"
                "\t\t\tif unfiltered {\n"
                "\t\t\t\tif nameUsed != nil {\n"
                "\t\t\t\t\tnameUsed[dedupKey] = struct{}{}\n"
                "\t\t\t\t} else if !hasDedupKey {\n"
                "\t\t\t\t\tfirstDedupKey, hasDedupKey = dedupKey, true\n"
                "\t\t\t\t} else if firstDedupKey != dedupKey {\n"
                "\t\t\t\t\tnameUsed = make(map[dnsClientDedupKey]struct{}, len(s.clients))\n"
                "\t\t\t\t\tnameUsed[firstDedupKey] = struct{}{}\n"
                "\t\t\t\t\tnameUsed[dedupKey] = struct{}{}\n"
                "\t\t\t\t}\n"
                "\t\t\t}\n"
                "\t\t\tclients = append(clients, client)\n"
                "\t\t\tclientNames = append(clientNames, client.Name())\n"
                "\t\t\tif client.finalQuery {\n"
                "\t\t\t\tlogDecision(s.ctx, domain, domainRules, clientNames)\n"
                "\t\t\t\treturn clients\n"
                "\t\t\t}\n"
                "\t\t}\n"
                "\t}\n"
                "\n"
                "\tlogDecision(s.ctx, domain, domainRules, clientNames)\n"
                "\n"
                "\tif len(clients) == 0 {\n"
                "\t\tif len(s.clients) > 0 {\n"
                "\t\t\tclients = append(clients, s.clients[0])\n"
                "\t\t\tclientNames = append(clientNames, s.clients[0].Name())\n"
                "\t\t\terrors.LogWarning(s.ctx, \"domain \", domain, \" will use the first DNS: \", clientNames)\n"
                "\t\t} else {\n"
                "\t\t\terrors.LogError(s.ctx, \"no DNS clients available for domain \", domain, \" and no default clients configured\")\n"
                "\t\t}\n"
                "\t}\n"
                "\n"
                "\treturn clients\n"
                "}\n"
            )
            if old_sort not in dcode:
                raise RuntimeError(f"❌ [DNS/AntiPoison-V5.9.26] 未能在 {dns_go_path} 匹配 sortClients 锚点")
            dcode = dcode.replace(old_sort, new_sort, 1)
            with open(dns_go_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(dcode)
            print(f"  ✔ [DNS/AntiPoison-V5.9.26] 已为 {dns_go_path} 注入 DNS 同名去重与防投毒防泄漏补丁")

        install_go_file("app_dns/zz_dns_dedup_test.go", os.path.join("app", "dns", "zz_dns_dedup_test.go"))

    # E) app/dns/nameserver_cached.go: 借鉴 Xray-core 上游主线 DoChan+WithoutCancel Singleflight 隔离 + sing-box 1.14 仅正向过期缓存 0ms 乐观返回并后台异步刷新
    nc_path = os.path.join("app", "dns", "nameserver_cached.go")
    if os.path.exists(nc_path):
        with open(nc_path, "r", encoding="utf-8") as f:
            ncode = f.read()
        if "[DNS-SWR-DOCHAN-V5.9.22]" in ncode:
            print(f"  ✔ [DNS/Cached-V5.9.22] {nc_path} 已包含 DoChan 隔离与正向 Optimistic SWR 补丁 (幂等跳过)")
        else:
            old_stale = (
                "\t\t\t\tif cache.serveStale && (cache.serveExpiredTTL == 0 || cache.serveExpiredTTL < ttl) {\n"
                '\t\t\t\t\terrors.LogDebugInner(ctx, err, cache.name, " cache OPTIMISTE ", fqdn, " -> ", ips)\n'
            )
            new_stale = (
                "\t\t\t\t// [DNS-SWR-DOCHAN-V5.9.22] 借鉴 sing-box 1.14 乐观缓存：仅当历史正向记录(err==nil且有IP)过期24h内时 0ms 先行返回并后台刷新\n"
                "\t\t\t\tif (cache.serveStale && (cache.serveExpiredTTL == 0 || cache.serveExpiredTTL < ttl)) ||\n"
                "\t\t\t\t\t(!cache.serveStale && err == nil && len(ips) > 0 && ttl > -86400) {\n"
                '\t\t\t\t\terrors.LogDebugInner(ctx, err, cache.name, " cache OPTIMISTE ", fqdn, " -> ", ips)\n'
            )
            old_fetch = (
                "\tv, _, _ := s.getCacheController().requestGroup.Do(key, func() (any, error) {\n"
                "\t\treturn doFetch(ctx, s, fqdn, option), nil\n"
                "\t})\n"
                "\tret := v.(result)\n\n"
                "\treturn ret.ips, ret.ttl, ret.error"
            )
            new_fetch = (
                "\t// [DNS-SWR-DOCHAN-V5.9.22] [V5.9.53] DoChan + WithoutCancel，缩短死链 Singleflight 上限至 2.6s(仍覆盖 0/500/1200ms 重试)，防止 1.1.1.1 断流拖死其他出站 4~8s\n"
                "\tch := s.getCacheController().requestGroup.DoChan(key, func() (any, error) {\n"
                "\t\tsharedCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2600*time.Millisecond)\n"
                "\t\tdefer cancel()\n"
                "\t\treturn doFetch(sharedCtx, s, fqdn, option), nil\n"
                "\t})\n"
                "\tselect {\n"
                "\tcase <-ctx.Done():\n"
                "\t\treturn nil, 0, ctx.Err()\n"
                "\tcase res := <-ch:\n"
                "\t\tret := res.Val.(result)\n"
                "\t\treturn ret.ips, ret.ttl, ret.error\n"
                "\t}"
            )
            if old_stale not in ncode or old_fetch not in ncode:
                raise RuntimeError(f"❌ [DNS/Cached-V5.9.22] 未能在 {nc_path} 匹配锚点")
            ncode = ncode.replace(old_stale, new_stale, 1).replace(old_fetch, new_fetch, 1)
            with open(nc_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(ncode)
            print(f"  ✔ [DNS/Cached-V5.9.22] 已为 {nc_path} 注入 DoChan 并发隔离与仅正向 0ms 乐观缓存刷新")

    # F) transport/internet/dialer.go + happy_eyeballs.go: 借鉴 sing-box 默认 RFC 8305 (120ms/4并发) 多 IP TCP 竞速与首连胜出即刻返回
    dialer_path = os.path.join("transport", "internet", "dialer.go")
    he_path = os.path.join("transport", "internet", "happy_eyeballs.go")
    if os.path.exists(dialer_path) and os.path.exists(he_path):
        with open(dialer_path, "r", encoding="utf-8") as f:
            dlcode = f.read()
        if "[HE-AUTO-V5.9.22]" in dlcode:
            print(f"  ✔ [Dialer/HE-V5.9.22] {dialer_path} 已激活默认多 IP Happy Eyeballs 竞速 (幂等跳过)")
        else:
            old_dl = "\t\t} else if sockopt.HappyEyeballs == nil || sockopt.HappyEyeballs.TryDelayMs == 0 || sockopt.HappyEyeballs.MaxConcurrentTry == 0 || len(ips) < 2 || len(sockopt.DialerProxy) > 0 || dest.Network != net.Network_TCP {"
            new_dl = (
                "\t\t// [HE-AUTO-V5.9.22] 解析出多 IP 时即使未配置 HappyEyeballs JSON 也自动触发 120ms/4 并发 RFC 8305 竞速，避免单 IP 随机踩中黑洞/卡死 IPv6\n"
                "\t\t} else if len(ips) < 2 || len(sockopt.DialerProxy) > 0 || dest.Network != net.Network_TCP {"
            )
            if old_dl not in dlcode:
                raise RuntimeError(f"❌ [Dialer/HE-V5.9.22] 未能在 {dialer_path} 匹配 HappyEyeballs 判定锚点")
            dlcode = dlcode.replace(old_dl, new_dl, 1)
            with open(dialer_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(dlcode)
            print(f"  ✔ [Dialer/HE-V5.9.22] 已在 {dialer_path} 为多 IP TCP 出站启用自动 Happy Eyeballs")

        with open(he_path, "r", encoding="utf-8") as f:
            hecode = f.read()
        if "[HE-FASTWIN-V5.9.22]" in hecode:
            print(f"  ✔ [HE/FastWin-V5.9.22] {he_path} 已包含首连即刻返回与默认参数兜底 (幂等跳过)")
        else:
            old_he = (
                "func TcpRaceDial(ctx context.Context, src net.Address, ips []net.IP, port net.Port, sockopt *SocketConfig, domain string) (net.Conn, error) {\n"
                "\tif len(ips) < 2 {\n"
                '\t\tpanic("at least 2 ips is required to race dial")\n'
                "\t}\n\n"
                "\tprioritizeIPv6 := sockopt.HappyEyeballs.PrioritizeIpv6\n"
                "\tinterleave := sockopt.HappyEyeballs.Interleave\n"
                "\ttryDelayMs := time.Duration(sockopt.HappyEyeballs.TryDelayMs) * time.Millisecond\n"
                "\tmaxConcurrentTry := sockopt.HappyEyeballs.MaxConcurrentTry\n\n"
                "\tips = sortIPs(ips, prioritizeIPv6, interleave)\n"
                "\tnewCtx, cancel := context.WithCancel(ctx)\n"
                "\tdefer cancel()\n"
                "\tresultCh := make(chan *result, len(ips))\n"
                "\tnextTryIndex := 0\n"
                "\tactiveNum := uint32(0)\n"
                "\ttimer := time.NewTimer(0)\n"
                "\tvar winConn net.Conn\n"
                '\terrors.LogDebug(ctx, "happy eyeballs racing dial for ", domain, " with IPs ", ips)\n'
                "\tfor {\n"
                "\t\tselect {\n"
                "\t\tcase r := <-resultCh:\n"
                "\t\t\tactiveNum--\n"
                "\t\t\tselect {\n"
                "\t\t\tcase <-ctx.Done():\n"
                "\t\t\t\tcancel()\n"
                "\t\t\t\ttimer.Stop()\n"
                "\t\t\t\tif winConn != nil {\n"
                "\t\t\t\t\twinConn.Close()\n"
                "\t\t\t\t}\n"
                "\t\t\t\tif r.conn != nil {\n"
                "\t\t\t\t\tr.conn.Close()\n"
                "\t\t\t\t}\n"
                "\t\t\t\tif activeNum == 0 {\n"
                "\t\t\t\t\treturn nil, ctx.Err()\n"
                "\t\t\t\t}\n"
                "\t\t\t\tcontinue\n"
                "\t\t\tdefault:\n"
                "\t\t\t\tif r.conn != nil {\n"
                "\t\t\t\t\tcancel()\n"
                "\t\t\t\t\ttimer.Stop()\n"
                "\t\t\t\t\tif winConn == nil {\n"
                "\t\t\t\t\t\twinConn = r.conn\n"
                '\t\t\t\t\t\terrors.LogDebug(ctx, "happy eyeballs established connection for ", domain, " with IP ", ips[r.index])\n'
                "\t\t\t\t\t} else {\n"
                "\t\t\t\t\t\tr.conn.Close()\n"
                "\t\t\t\t\t}\n"
                "\t\t\t\t}\n"
                "\t\t\t\tif winConn != nil && activeNum == 0 {\n"
                "\t\t\t\t\treturn winConn, nil\n"
                "\t\t\t\t}\n"
                "\t\t\t\tif winConn != nil {\n"
                "\t\t\t\t\tcontinue\n"
                "\t\t\t\t}\n"
                "\t\t\t\tif nextTryIndex < len(ips) {\n"
                "\t\t\t\t\ttimer.Reset(0)\n"
                "\t\t\t\t\tcontinue\n"
                "\t\t\t\t}\n"
                "\t\t\t\tif activeNum == 0 {\n"
                '\t\t\t\t\terrors.LogDebugInner(ctx, r.err, "happy eyeballs no connection established for ", domain)\n'
                "\t\t\t\t\treturn nil, r.err\n"
                "\t\t\t\t}\n"
                "\t\t\t\ttimer.Stop()\n"
                "\t\t\t\tcontinue\n"
                "\t\t\t}\n\n"
                "\t\tcase <-timer.C:\n"
                "\t\t\tif nextTryIndex == len(ips) || activeNum == maxConcurrentTry {\n"
                '\t\t\t\tpanic("impossible situation")\n'
                "\t\t\t}\n"
                "\t\t\tgo tcpTryDial(newCtx, src, sockopt, ips[nextTryIndex], port, nextTryIndex, resultCh)\n"
                "\t\t\tactiveNum++\n"
                "\t\t\tnextTryIndex++\n"
                "\t\t\tif nextTryIndex == len(ips) || activeNum == maxConcurrentTry {\n"
                "\t\t\t\ttimer.Stop()\n"
                "\t\t\t} else {\n"
                "\t\t\t\ttimer.Reset(tryDelayMs)\n"
                "\t\t\t}\n"
                "\t\t\tcontinue\n"
                "\t\t}\n"
                "\t}\n"
                "}"
            )
            new_he = (
                "// [HE-FASTWIN-V5.9.22] 异步排空败者连接，避免 TcpRaceDial 等待慢节点 teardown 阻塞胜出连接\n"
                "func drainRaceConns(resultCh <-chan *result, rem uint32) {\n"
                "\tfor rem > 0 {\n"
                "\t\tr := <-resultCh\n"
                "\t\trem--\n"
                "\t\tif r != nil && r.conn != nil {\n"
                "\t\t\t_ = r.conn.Close()\n"
                "\t\t}\n"
                "\t}\n"
                "}\n\n"
                "func TcpRaceDial(ctx context.Context, src net.Address, ips []net.IP, port net.Port, sockopt *SocketConfig, domain string) (net.Conn, error) {\n"
                "\tif len(ips) < 2 {\n"
                '\t\tpanic("at least 2 ips is required to race dial")\n'
                "\t}\n\n"
                "\tprioritizeIPv6 := sockopt != nil && sockopt.DomainStrategy.PreferIP6() && !sockopt.DomainStrategy.PreferIP4()\n"
                "\tinterleave := uint32(1)\n"
                "\ttryDelayMs := 120 * time.Millisecond\n"
                "\tmaxConcurrentTry := uint32(4)\n"
                "\tif sockopt != nil && sockopt.HappyEyeballs != nil {\n"
                "\t\tprioritizeIPv6 = sockopt.HappyEyeballs.PrioritizeIpv6\n"
                "\t\tif sockopt.HappyEyeballs.Interleave > 0 {\n"
                "\t\t\tinterleave = sockopt.HappyEyeballs.Interleave\n"
                "\t\t}\n"
                "\t\tif sockopt.HappyEyeballs.TryDelayMs > 0 {\n"
                "\t\t\ttryDelayMs = time.Duration(sockopt.HappyEyeballs.TryDelayMs) * time.Millisecond\n"
                "\t\t}\n"
                "\t\tif sockopt.HappyEyeballs.MaxConcurrentTry > 0 {\n"
                "\t\t\tmaxConcurrentTry = sockopt.HappyEyeballs.MaxConcurrentTry\n"
                "\t\t}\n"
                "\t}\n\n"
                "\tips = sortIPs(ips, prioritizeIPv6, interleave)\n"
                "\tnewCtx, cancel := context.WithCancel(ctx)\n"
                "\tdefer cancel()\n"
                "\tresultCh := make(chan *result, len(ips))\n"
                "\tnextTryIndex := 0\n"
                "\tactiveNum := uint32(0)\n"
                "\ttimer := time.NewTimer(0)\n"
                "\tdefer timer.Stop()\n"
                '\terrors.LogDebug(ctx, "happy eyeballs racing dial for ", domain, " with IPs ", ips)\n'
                "\tfor {\n"
                "\t\tselect {\n"
                "\t\tcase <-ctx.Done():\n"
                "\t\t\tcancel()\n"
                "\t\t\ttimer.Stop()\n"
                "\t\t\tif activeNum > 0 {\n"
                "\t\t\t\tgo drainRaceConns(resultCh, activeNum)\n"
                "\t\t\t}\n"
                "\t\t\treturn nil, ctx.Err()\n"
                "\t\tcase r := <-resultCh:\n"
                "\t\t\tactiveNum--\n"
                "\t\t\tselect {\n"
                "\t\t\tcase <-ctx.Done():\n"
                "\t\t\t\tcancel()\n"
                "\t\t\t\ttimer.Stop()\n"
                "\t\t\t\tif r.conn != nil {\n"
                "\t\t\t\t\tr.conn.Close()\n"
                "\t\t\t\t}\n"
                "\t\t\t\tif activeNum > 0 {\n"
                "\t\t\t\t\tgo drainRaceConns(resultCh, activeNum)\n"
                "\t\t\t\t}\n"
                "\t\t\t\treturn nil, ctx.Err()\n"
                "\t\t\tdefault:\n"
                "\t\t\t\tif r.conn != nil {\n"
                "\t\t\t\t\tcancel()\n"
                "\t\t\t\t\ttimer.Stop()\n"
                '\t\t\t\t\terrors.LogDebug(ctx, "happy eyeballs established connection for ", domain, " with IP ", ips[r.index])\n'
                "\t\t\t\t\tif activeNum > 0 {\n"
                "\t\t\t\t\t\tgo drainRaceConns(resultCh, activeNum)\n"
                "\t\t\t\t\t}\n"
                "\t\t\t\t\treturn r.conn, nil\n"
                "\t\t\t\t}\n"
                "\t\t\t\tif nextTryIndex < len(ips) {\n"
                "\t\t\t\t\ttimer.Reset(0)\n"
                "\t\t\t\t\tcontinue\n"
                "\t\t\t\t}\n"
                "\t\t\t\tif activeNum == 0 {\n"
                '\t\t\t\t\terrors.LogDebugInner(ctx, r.err, "happy eyeballs no connection established for ", domain)\n'
                "\t\t\t\t\treturn nil, r.err\n"
                "\t\t\t\t}\n"
                "\t\t\t\ttimer.Stop()\n"
                "\t\t\t\tcontinue\n"
                "\t\t\t}\n\n"
                "\t\tcase <-timer.C:\n"
                "\t\t\tif nextTryIndex == len(ips) || activeNum == maxConcurrentTry {\n"
                "\t\t\t\ttimer.Stop()\n"
                "\t\t\t\tcontinue\n"
                "\t\t\t}\n"
                "\t\t\tgo tcpTryDial(newCtx, src, sockopt, ips[nextTryIndex], port, nextTryIndex, resultCh)\n"
                "\t\t\tactiveNum++\n"
                "\t\t\tnextTryIndex++\n"
                "\t\t\tif nextTryIndex == len(ips) || activeNum == maxConcurrentTry {\n"
                "\t\t\t\ttimer.Stop()\n"
                "\t\t\t} else {\n"
                "\t\t\t\ttimer.Reset(tryDelayMs)\n"
                "\t\t\t}\n"
                "\t\t\tcontinue\n"
                "\t\t}\n"
                "\t}\n"
                "}"
            )
            if old_he not in hecode:
                raise RuntimeError(f"❌ [HE/FastWin-V5.9.22] 未能在 {he_path} 匹配 TcpRaceDial 锚点")
            hecode = hecode.replace(old_he, new_he, 1)
            with open(he_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(hecode)
            print(f"  ✔ [HE/FastWin-V5.9.22] 已为 {he_path} 注入 RFC8305 默认兜底与胜出连接零等待立即返回")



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
