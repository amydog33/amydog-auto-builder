import os
import re

from .common import install_go_file


def apply_vpngate_patches():
    # =========================================================================
    # 6. 注入跨层漫游信号 & VPNGate 严格协议隔离主引擎 (SSTP / SoftEther SSL / SSL-UDP)
    # =========================================================================
    if os.path.exists("common/errors"):
        install_go_file("common_errors/wg_roam_signal.go", "common/errors/wg_roam_signal.go")
        print("  ✔ [CrossLayer] 已注入跨层漫游信号 common/errors/wg_roam_signal.go")

    socks_dir = "proxy/socks"
    if not os.path.exists(socks_dir):
        return

    vg_file = os.path.join(socks_dir, "vpngate_sstp.go")
    install_go_file("proxy_socks/vpngate_sstp.go", vg_file)

    client_go = os.path.join(socks_dir, "client.go")
    with open(client_go, "r", encoding="utf-8") as f:
        c_code = f.read()

    hook_snippet = """
	if isVPNGateServer(server) {
		return handleVPNGateFixedNode(ctx, server.Destination, destination, link, dialer)
	}
"""
    if "handleVPNGateFixedNode" not in c_code:
        new_code, n = re.subn(
            r"(func\s*\(c\s*\*Client\)\s*Process\s*\([^)]*\)[^{]*\{[\s\S]*?server\s*:=\s*[^\n]+)",
            r"\1\n" + hook_snippet,
            c_code,
            count=1,
        )
        if n == 0:
            raise RuntimeError("❌ 未能在 proxy/socks/client.go 的 Process 函数中匹配到 server 变量赋值行！")
        with open(client_go, "w", encoding="utf-8", newline="\n") as f:
            f.write(new_code)
        print("  ✔ [VPNGate 严格协议隔离主引擎] 成功注入")

    # =========================================================================
    # 7. 注入 VPNGate OpenVPN 严格协议引擎 (250ms UDP ARQ + 隧道优先 DNS + 动态 MTU/MSS)
    # =========================================================================
    ovpn_file = os.path.join(socks_dir, "vpngate_openvpn.go")
    install_go_file("proxy_socks/vpngate_openvpn.go", ovpn_file)
    print("  ✔ [VPNGate OpenVPN 严格协议引擎] 成功注入 (250ms UDP ARQ + 隧道优先 DNS + 动态 MTU/MSS)")

    if os.system("go mod tidy") != 0:
        raise RuntimeError("❌ go mod tidy 执行失败！")
    print("  ✔ [Go Mod] 已同步 gVisor 与全协议依赖树")
