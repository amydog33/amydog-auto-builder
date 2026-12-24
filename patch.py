#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Xray-core 模块化定制补丁总入口 (零前端冗余文件，独立 Python/Go 分层架构)
CI / 本地用法（在 Xray-core 源码根目录执行）：
    python ../patch.py
    python ../patch.py --profile high-throughput

不传 --profile 时，优先读取 XRAY_BUILD_PROFILE，未设置则使用 stable。
"""

import argparse
import os
import sys

PATCH_VERSION = "V5.9.79"
BUILD_PROFILES = ("stable", "high-throughput", "weak-network")
PROFILE_LABELS = {
    "stable": "Windows-Stable",
    "high-throughput": "Windows-HighThroughput",
    "weak-network": "Windows-WeakNetwork",
}

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

from patches.core_tls import apply_core_tls_and_transport_patches
from patches.compatibility import verify_inputs, verify_outputs
from patches.finalmask import patch_udp_path
from patches.routed_vless import patch_routed_vless
from patches.dns_and_sockopt import (
    patch_dns_and_wg_domain_v585,
    patch_wg_sockopt_v595,
)
from patches.tcp_lightweight import patch_xray_lightweight_tcp_v581
from patches.vpngate import apply_vpngate_patches
from patches.warp_suite import patch_warp_suite


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Apply the modular Xray-core patches to the current source tree."
    )
    parser.add_argument(
        "--profile",
        choices=BUILD_PROFILES,
        metavar="PROFILE",
        help=(
            "Windows build profile. Overrides XRAY_BUILD_PROFILE; "
            "defaults to stable when neither is provided."
        ),
    )
    return parser.parse_args(argv)


def resolve_profile(value=None):
    """Resolve and validate the build profile used by both CI and local runs."""
    raw = os.environ.get("XRAY_BUILD_PROFILE", "stable") if value is None else value
    profile = raw.strip().lower()
    if profile not in BUILD_PROFILES:
        source = "XRAY_BUILD_PROFILE" if value is None else "--profile"
        raise SystemExit(
            f"Unsupported {source}={raw!r}; choose one of: "
            + ", ".join(BUILD_PROFILES)
        )
    return profile


def main(argv=None):
    args = parse_args(argv)
    profile = resolve_profile(args.profile)

    print(f">>> [Patch {PATCH_VERSION}/{profile}] 开始应用 Windows 核心补丁...")
    verify_inputs()
    apply_core_tls_and_transport_patches()
    patch_routed_vless()
    patch_udp_path()
    apply_vpngate_patches()
    patch_warp_suite(
        enable_gvisor=True,
        enable_keepalive=True,
        enable_rebind=True,
        enable_junk=True,
        enable_udpbuf=True,
        enable_obfs=True,
    )
    patch_dns_and_wg_domain_v585()
    patch_wg_sockopt_v595()
    patch_xray_lightweight_tcp_v581(profile)
    apply_build_profile_label(profile)
    verify_outputs(profile, f"Custom-{PATCH_VERSION}-{PROFILE_LABELS[profile]}")
    print(f"🎉 Xray 核心补丁注入完成！({PATCH_VERSION}/{profile}) 请执行 Windows 编译。")


def apply_build_profile_label(profile):
    """Embed the selected profile in `xray version` output."""
    path = os.path.join("core", "core.go")
    if not os.path.exists(path):
        raise RuntimeError(f"Missing Xray version source: {path}")

    import re

    label = PROFILE_LABELS[profile]
    with open(path, "r", encoding="utf-8") as f:
        code = f.read()

    pattern = r'(?m)^(\s*build\s*=\s*)"Custom(?:-[^"]+)?"(?:\s*// \[CUSTOM-WINDOWS-PROFILE\])?\s*$'
    replacement = rf'\1"Custom-{PATCH_VERSION}-{label}" // [CUSTOM-WINDOWS-PROFILE]'
    code, count = re.subn(pattern, replacement, code, count=1)
    if count != 1:
        raise RuntimeError(f"Could not set Windows profile label in {path}")

    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(code)


if __name__ == "__main__":
    main()
