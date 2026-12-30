"""Build checks for the pinned Xray and Go sources, including previously optional patches."""

import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

from .common import FILES_DIR
from .tcp_lightweight import TCP_PROFILES


GVisor = "v0.0.0-20260122175437-89a5d21be8f0"
GV_DIR = Path("_gvisor_patched")
TEMPLATES = {
    "common_errors": "common/errors", "app_dns": "app/dns",
    "proxy_tun": "proxy/tun", "proxy_wireguard": "proxy/wireguard",
    "wg_device": "_wg_patched/device", "proxy_socks": "proxy/socks",
    "transport_tls": "transport/internet/tls", "internet": "transport/internet",
    "udphop": "transport/internet/finalmask/udphop",
    "infra_conf": "infra/conf", "masque": "transport/internet/masque",
}


def require(path, *checks):
    text = Path(path).read_text(encoding="utf-8")
    for item in checks:
        needle, count = item if isinstance(item, tuple) else (item, 1)
        actual = text.count(needle)
        if actual != count:
            raise RuntimeError(f"{path}: expected {count} occurrence(s) of {needle!r}, found {actual}")


def verify_inputs():
    require("common/version/version.go", "Major byte = 26\n\tMinor byte = 12\n\tPatch byte = 22")
    require("go.mod", "module github.com/xtls/xray-core", "gvisor.dev/gvisor " + GVisor,
            "golang.zx2c4.com/wireguard v0.0.0-20250521234502-f333402bd9cb")
    require("app/proxyman/inbound/udp.go", "udpSessionPipeBufferSize = 64 * 1024",
            "pipe.WithSizeLimit(udpSessionPipeBufferSize)")
    require("app/dns/nameserver_cached.go", "requestGroup.DoChan(key,", "defer context.AfterFunc(server.ctx, cancel)()")
    require("proxy/wireguard/client.go", "h.bind.SetCtx(upCtx)", "defer h.bind.SetCtx(h.ctx)",
            "context.WithCancel(context.WithoutCancel(ctx))", "defer context.AfterFunc(h.ctx, cancel)()")
    require("transport/internet/finalmask.go", "func (fm FinalMask) HasMasks() bool")
    for name in ("proxy/tun/tcp_lightweight.go", "proxy/tun/stack.go", "proxy/tun/stack_test.go", "proxy/wireguard/bind.go",
                 "proxy/wireguard/netstack.go", "proxy/socks/client.go", "app/proxyman/outbound/handler.go",
                 "app/dispatcher/default.go", "app/dns/dns.go", "app/dns/nameserver_udp.go",
                 "transport/internet/dialer.go", "transport/internet/hysteria/dialer.go",
                 "transport/internet/hysteria/congestion/bbr/bbr_sender.go", "transport/internet/tls/config.go", "transport/internet/tls/tls.go",
                 "transport/internet/masque/warp.go",
                 "transport/internet/websocket/dialer.go", "transport/internet/grpc/dial.go"):
        if not Path(name).is_file():
            raise RuntimeError(f"Missing required patch target: {name}")
    # Earlier builder releases modified GOROOT in place. Refuse a contaminated toolchain.
    root = Path(subprocess.check_output(["go", "env", "GOROOT"], text=True).strip()) / "src/crypto/tls"
    for name in ("handshake_client.go", "handshake_client_tls13.go"):
        require(root / name, ("[SAFE-PATCH]", 0), ("[MASQUE-RPK]", 0))
    print("  ✔ [Upstream] v26.12.22: native 64 KiB UDP, DNS singleflight and WireGuard lifetimes")


def prepare_gvisor():
    """Use the Go-verified module archive, not files patched in a shared module cache."""
    module = "gvisor.dev/gvisor"
    info = json.loads(subprocess.check_output(["go", "list", "-m", "-json", module]))
    if info.get("Version") != GVisor:
        raise RuntimeError(f"Unexpected gVisor version: {info.get('Version')}")
    if "Replace" in info:
        if info["Replace"]["Path"] != "./_gvisor_patched" or GV_DIR.is_symlink() or not GV_DIR.is_dir():
            raise RuntimeError("Unexpected gVisor replacement; rebuild from clean sources")
        return str(GV_DIR)
    if GV_DIR.exists():
        raise RuntimeError(f"Unexpected existing {GV_DIR}; rebuild from clean sources")
    download = json.loads(subprocess.check_output(["go", "mod", "download", "-json", module]))
    require("go.sum", f"{module} {GVisor} {download['Sum']}\n")
    prefix = f"{module}@{GVisor}/"
    with tempfile.TemporaryDirectory(dir=".") as tmp, zipfile.ZipFile(download["Zip"]) as z:
        if any(not n.startswith(prefix) or ".." in n.split("/") or "\\" in n for n in z.namelist()):
            raise RuntimeError("Unexpected gVisor module archive")
        z.extractall(tmp)
        (Path(tmp) / prefix).rename(GV_DIR)
    subprocess.run(["go", "mod", "edit", "-replace=gvisor.dev/gvisor=./_gvisor_patched"], check=True)
    return str(GV_DIR)


def verify_outputs(profile, label):
    settings = TCP_PROFILES[profile]
    require("core/core.go", f'"{label}"')
    constants = {
        "InitialCwndMSS": settings["initial_cwnd_mss"], "AckEveryMSS": settings["ack_every_mss"],
        "SYNRTOTicks": settings["syn_rto_ticks"], "GrowthFactor": settings["growth_factor"] or 0,
        "GrowthAckDivisor": settings["growth_ack_divisor"] or 1, "SoftLossNumerator": settings["soft_loss_num"] or 0,
        "SoftLossDenominator": settings["soft_loss_den"], "SoftLossFloorMSS": settings["soft_loss_floor_mss"],
        "RTOFloorMSS": settings["rto_floor_mss"] or 0,
    }
    require("proxy/tun/tcp_lightweight.go", f"[XRAY-BUILD-PROFILE:{profile}]",
            f"tcpWindow = {settings['window']} //", f"tcpLargeWindow = {settings['large_window']} //",
            f"tcpWindowShift = {settings['shift']} //", f"tcpHeld = {settings['held']} //",
            f"tcpGiveUpTicks    = {settings['give_up_minutes']} * tcpMinuteTicks",
            *(f"warpRemote{k} = {v}\n" for k, v in constants.items()))
    require("proxy/tun/stack.go", "registerWGTCPConn(c)", "streams warpStreams")
    require("proxy/tun/tcp_lightweight.go", "c.startDownload()", "c.sampleDownload(int(c.rcvHeldBytes-heldBefore), false)",
            "fresh := (c.rcvNxt - seq) - (heldBefore - c.rcvHeldBytes)", "c.sampleDownload(int(fresh), true)",
            "c.downloadWindow(max(c.window-c.rcvLen, 0))", "c.rcvAdvertised < c.downloadTarget()/2", "c.resetDownload()",
            'warpRemoteBuildProfile == "high-throughput" && c.stack.stamps && over > c.rcvHeld[i].data.Len()',
            "c.holdOverlap(i, seq, payload)", "c.repairShortGap()", "c.shortGap(window)")
    require("proxy/tun/stack_test.go", "synctest.Test(t, checkTCPLargeSegment)", "int32(r.ack-acked) < s.window/4")
    require("app/dns/dns.go", "clientPlan             dnsClientPlan", ("func (s *DNS) sortClients(", 0))
    require("app/dns/nameserver_cached.go", "!cache.serveStale && err == nil && len(ips) > 0 && ttl > -86400",
            "context.WithoutCancel(ctx), 2600*time.Millisecond)", "context.WithTimeout(root, 8*time.Second)",
            "requestGroup.DoChan(key,", "defer context.AfterFunc(server.ctx, cancel)()")
    require("app/dns/nameserver_udp.go", "500 * time.Millisecond, 700 * time.Millisecond", "s.recentDone[id] = time.Now().Add(15 * time.Second)")
    require("transport/internet/dialer.go", "} else if len(ips) < 2 || len(sockopt.DialerProxy) > 0 || dest.Network != net.Network_TCP {",
            "return TcpRaceDial(", ("func TcpRaceDial(", 0))
    require("app/proxyman/outbound/handler.go", "h.Proxy.(interface{ PreserveTargetDomain() bool })", "preserver.PreserveTargetDomain()")
    require("proxy/socks/client.go", "handleVPNGateFixedNode(ctx, server.Destination, destination, link, c.parent.Transport)")
    require("proxy/wireguard/client.go", "func (*Handler) PreserveTargetDomain() bool", "bind.SetFinalMask(streamSettings.FinalMask.HasMasks())",
            'h.tnet.DialContext(ctx, "udp",', "dialTimeout = 12 * time.Second", "func (c *PacketCounterConnection) UnwrapUDPConn()",
            'persistent_keepalive_interval=34\\n', "defer h.bind.SetCtx(h.ctx)", 'h.tnet.DialContext(ctx, "tcp",',
            "defer timer.SetTimeout(0)", ("type cache struct {", 0))
    require("proxy/wireguard/server.go", ('persistent_keepalive_interval=34\\n', 2))
    require("proxy/wireguard/netstack.go", "const netTunQueue = 2048", "make(chan *buf.Buffer, 256)", "return 64 // [WG-BATCH-",
            "effMTU := 1280", "if m, merr := tun.MTU(); merr == nil && m > 0 && m < effMTU {",
            "if maxMSS >= 536 && (pkt[ipHL+13]&0x06) == 0x02 {", "if uint16(vsum) == 0xffff {",
            "450 * time.Millisecond", ("1800*time.Millisecond", 2), "xtun.NewStack(ctx,",
            "tnet.dialResolvedTCP(ctx, host, uint16(port), acceptV4, acceptV6)", ("tnet.cache.", 0))
    require("proxy/wireguard/zz_wg_resolve.go", "wait := 35 * time.Millisecond", "wait = 45 * time.Millisecond",
            "3500*time.Millisecond", "close(f.done)", "UnwrapErr: ctx.Err()")
    require("proxy/wireguard/zz_wg_dial.go", "const stagger = 220 * time.Millisecond", "const maxConc = 4",
            "budget := 4 * time.Second", "time.Until(until)/time.Duration(waves)", "add(flight.final)", "[WG-DIAL-SLOW]")
    bind = Path("proxy/wireguard/bind.go").read_text(encoding="utf-8")
    if not bind.index("var cur net.PacketConn") < bind.index("case rep := <-shadowCh:") < bind.index("cur.ReadFrom(bufs[0])"):
        raise RuntimeError("A handover can strand the queued Type 2 reply")
    require("proxy/wireguard/bind.go", "return 64 // [WG-BATCH-", "now.Sub(b.hsStartAt) < 4500*time.Millisecond",
            "b.backoffPending(ch, until, time.Now())", "stillWaiting && wakeDev != nil",
            "b.hsStreak == 2 && (b.lastRebind.IsZero() || now.Sub(b.lastRebind) >= 6*time.Second)",
            "now.Sub(b.lastPayloadRxAt) <= 3500*time.Millisecond", "trueBlackhole := !hasRecentPayload && wRx == 0 && wTx >= 48",
            "now.Sub(b.lastHealAt) >= 45*time.Second", "now.Sub(b.lastRebind) >= 45*time.Second", ("ratioTrickle", 0),
            "if dyn := ewmaRTT + 180*time.Millisecond; dyn > shadowWait {", "if shadowWait > 650*time.Millisecond {",
            "copy(bufs[i][1:4], b.reserved[:])\n\t\t\t}\n\t\t}\n\t\treturn b.sendWGPacketBatch(c, bufs, dstUDP)",
            ("maybeScheduleSmallDup", 0), ("wgDupWorker", 0), ("wgDupItem", 0),
            "s.SetReadBuffer(12 * 1024 * 1024)", "s.SetWriteBuffer(12 * 1024 * 1024)")
    require("go.mod", "gvisor.dev/gvisor => ./_gvisor_patched", "golang.zx2c4.com/wireguard => ./_wg_patched")
    require("_wg_patched/device/device.go", "wgRxLoss wgRxLossTracker", "device.wgRxLoss.reset()",
            "sb.SetWGDevice(device)", ("RegisterFastHealDevice(", 0))
    require("_wg_patched/device/fast_rekey.go", "r := &d.wgRxLoss", "r := &target.wgRxLoss",
            ("wgFastHealDevs", 0), ("wgRxLossByKP", 0))
    require("_wg_patched/tun/netstack/tun.go", "tcpip.TCPRecovery(0)", "wgWrapBackpressureEP(dev.ep, 8192)", "12 * time.Millisecond")
    tcp = GV_DIR / "pkg/tcpip/transport/tcp"
    require(tcp / "snd.go", "InitialCwnd = 64")
    require(tcp / "protocol.go", "DefaultReceiveBufferSize = 8 << 20", "DefaultSendBufferSize = 6 << 20", "MaxBufferSize = 32 << 20")
    require(tcp / "cubic.go", "Beta: 0.85,", "C:    0.80,", "c.WMax * 0.96", "3.0*((1.0-c.Beta)/(1.0+c.Beta))", ("[WG-CUBIC-HYBLA-V5.9.66]", 2))
    require("transport/internet/hysteria/dialer.go", "len(c.finalMask.SocketSettings.DialerProxy)", "quicConfig.InitialPacketSize = 1200",
            "quicConfig.DisablePathMTUDiscovery = true", "quicConfig.KeepAlivePeriod = 15 * time.Second",
            "DisableGSO: quicParams.DisableGSO || chainedProxy")
    require("transport/internet/hysteria/congestion/bbr/bbr_sender.go", "priorInFlight -= bytes",
            "b.sampler.OnPacketSent(sentTime, packetNumber, bytes, priorInFlight, isRetransmittable)",
            "target = max(target, b.congestionWindow/2)")
    require("transport/internet/grpc/dial.go", "grpc.WithInitialWindowSize(4 * 1024 * 1024)", "grpc.WithInitialConnWindowSize(16 * 1024 * 1024)")
    require("transport/internet/websocket/dialer.go", "ReadBufferSize: 64 * 1024,", "WriteBufferSize: 64 * 1024,")
    require("transport/internet/tls/config.go", "[ALLOW-UNPINNED-TLS]", "AllowUnpinnedTLS     bool",
            "AllowUnpinnedTLS:     len(c.VerifyPeerCertByName) == 0 && len(c.PinnedPeerCertSha256) == 0 && len(c.EchConfigList) == 0 && len(c.EchServerKeys) == 0 && len(c.Certificate) == 0,",
            ("config.InsecureSkipVerify = true", 3))
    require("transport/internet/masque/warp.go", "tlsConfig.Rand.(*xraytls.RandCarrier)",
            "len(r.PinnedPeerCertSha256) > 0 || len(r.VerifyPeerCertByName) > 0",
            "!bytes.Equal(leaf.RawSubjectPublicKeyInfo, config.Warp.PublicKey)")
    require("transport/internet/tls/tls.go", ("c = WrapRecordFragment(c)", 2))
    require("infra/conf/xray.go", "if err := validateOutboundTransportSecurity(rawConfig, senderSettings); err != nil {\n\t\treturn nil, err",
            "if requiresTransportSecurity(&vlessCfg.Address) {\n\t\t\tif err := plainVLESSError(vlessCfg); err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t\t// [ALLOW-PLAIN-VLESS]",
            'if tag := rule.GetTag(); tag != "" {\n\t\t\t\troutedTags[tag] = true',
            "if err == errPublicPlainVLESS && i > 0 && routedTags[rawOutboundConfig.Tag] {\n\t\t\toc = blockedVLESSOutbound(rawOutboundConfig.Tag)",
            "[ALLOW-PLAIN-VLESS]", "plainVLESSError(vlessCfg)")
    require("infra/conf/zz_routed_vless.go", "vless without TLS or other encryption is prohibited", "[VLESS-BLOCKED]",
            "[VLESS-PLAIN]", ("if c.Port == 80 {", 0),
            "invalid VLESS server address or port", "return nil",
            "serial.ToTypedMessage(&proxyman.SenderConfig{})", "freedom.RuleAction_Block")
    require("proxy/freedom/freedom.go", "rule.action == RuleAction_Block && rule.network == allNetworks && len(rule.port) == 0 && rule.ip == nil")
    require("app/dispatcher/default.go", ("notifyHUD(", 3))
    for system in ("windows", "linux", "darwin"):
        require(f"transport/internet/sockopt_{system}.go", "SO_RCVBUF, 7*1024*1024", "SO_SNDBUF, 7*1024*1024")
    require("transport/internet/finalmask.go", "dialer.UDPPath.PacketConn = conn")
    require("transport/internet/finalmask/udphop/conn.go", "c.dialer.UDPPath.Generation++")
    require("transport/internet/finalmask/noise/config.go", "wrapped.(*noiseConn).path = dialer.UDPPath")
    require("transport/internet/finalmask/noise/conn.go", "c.generation = c.path.Generation")
    templates = list(Path(FILES_DIR).glob("*/*.go"))
    expected_templates = 38
    if len(templates) != expected_templates:
        raise RuntimeError(f"Expected {expected_templates} Go templates for {label}, found {len(templates)}")
    for file in templates:
        dest = Path(TEMPLATES[file.parent.name]) / file.name
        if dest.read_text(encoding="utf-8") != file.read_text(encoding="utf-8"):
            raise RuntimeError(f"{dest}: installed Go template differs from {file}")
    print(f"  ✔ [Verify] {profile}: critical patches and {len(templates)} Go templates verified")
