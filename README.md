# 仓库模块导诊图（供 AI 快速定位，改代码前必读）
- patch.py：总入口、版本号 PATCH_VERSION、功能总开关
- patches/warp_suite.py：WARP/WireGuard 主逻辑（bind.go 64包批处理+热路径地址零分配缓存/激进RTT自适应握手竞速+50ms死口瞬救/握手波次飞行保护防冷启动早产换口退避死循环/真实黑洞断流自愈消除YouTube与长连接误杀/Chrome GREASE+扩展乱序 HTTP3 QUIC-Initial 与双模态1-RTT伪装/无锁小包突发退让、send.go UDP>160B 零冗余填充、netstack.go BatchSize=64批读+2048高吞吐队列+DNS(53)高优+QUIC FIFO零乱序、DNS对冲与SWR缓存、KeepAlive、gVisor LFN 16MB窗口、PR #7372）
- patches/files/wg_device/fast_rekey.go：WireGuard 快速重握、下行认证丢包率统计
- patches/files/proxy_wireguard/：WireGuard 独立组件（cps_decoy.go 诱饵、ewma_health.go 健康度、route_watch_*.go Windows切网监听、zz_warp_v5914_test.go 单测）
- patches/tcp_lightweight.py + patches/files/proxy_tun/zz_warp_speed_test.go：内置轻量 TCP 栈高BDP激进调优(4MB/8MB窗+48MSS起步+类CUBIC 0.75x柔和退避/4倍追窗/RTO保底4MSS+500ms初始SYN RTO+大小流分级SACK)、漫游唤醒卡死连接
- patches/dns_and_sockopt.py：外层 UDP DNS 补发、DNS 多规则按名称/出站/IPOption 同服务器去重、Singleflight DoChan 隔离与正向乐观缓存刷新、DNS 防投毒防泄漏、多 IP 默认 Happy Eyeballs 竞速、WireGuard TCP 域名透传、全平台 4MB UDP 缓冲
- patches/vpngate.py + patches/files/proxy_socks/vpngate_sstp.go：VPNGate 的 MS-SSTP、SoftEther SSL / SSL-UDP 加速
- patches/files/proxy_socks/vpngate_openvpn.go：VPNGate 的 OpenVPN TCP/UDP 引擎
- patches/core_tls.py + patches/files/transport_tls/record_fragment.go：Go TLS/x509 证书放行、SNI 分片(TCP_NODELAY防粘包)、VLESS 80 无TLS、gRPC 大窗口、WebSocket 64KB大缓冲、Hysteria2 BBR 修复(PR #7632/#7679)与链式 1200B MTU/禁PMTUD/15s保活、UDP 入站 64KB 会话缓冲(PR #7676)、UDP 10091 HUD
- patches/common.py：事务写入与通用辅助函数

## AI 修改规则
1. 每次收到用户现象或日志，先读本 README.md 定位对应的 1-2 个文件，严禁通读无关大文件。
2. 直接原地修改对应文件并同步递增 patch.py 的 PATCH_VERSION，不要输出补丁脚本，不要动 .github/workflows/，不要建前端文件。
3. 改完后只用 3 句话汇报改了什么，立刻停止。
4. package.json 已锁定为深色背景 3000 端口防空转保活，与 Xray 核心补丁 100% 解耦，严禁任何情况下的修改（不得改回白底、不得增删脚本或引入业务代码）。

