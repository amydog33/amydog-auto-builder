#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Xray-core 模块化定制补丁总入口 (零前端冗余文件，独立 Python/Go 分层架构)
CI / 本地用法（在 Xray-core 源码根目录执行）：
    python ../patch.py
"""

import os
import sys

PATCH_VERSION = "V5.9.20"

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

from patches.core_tls import apply_core_tls_and_transport_patches
from patches.dns_and_sockopt import (
    patch_dns_and_wg_domain_v585,
    patch_wg_sockopt_v595,
)
from patches.tcp_lightweight import patch_xray_lightweight_tcp_v581
from patches.vpngate import apply_vpngate_patches
from patches.warp_suite import patch_warp_suite


def main():
    print(f">>> [Patch {PATCH_VERSION}] 开始应用模块化加速、防CF限流、全协议兼容与激进调优补丁...")
    apply_core_tls_and_transport_patches()
    apply_vpngate_patches()
    patch_warp_suite(
        enable_gvisor=True,
        enable_pr7372=True,
        enable_keepalive=True,
        enable_rebind=True,
        enable_junk=True,
        enable_udpbuf=True,
        enable_obfs=True,
    )
    patch_dns_and_wg_domain_v585()
    patch_wg_sockopt_v595()
    patch_xray_lightweight_tcp_v581()
    print(f"🎉 Xray 核心所有定制补丁注入完成！({PATCH_VERSION}) 请执行编译即可。")


if __name__ == "__main__":
    main()
