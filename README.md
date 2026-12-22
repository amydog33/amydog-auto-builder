# 仓库模块导诊图（供 AI 快速定位，改代码前必读）

## Windows profile build and release

- 固定上游：XTLS/Xray-core `v26.11.9`；当前补丁版本：`V5.9.73`；目标平台：Windows amd64。
- `main` 是公共补丁源码、测试和构建逻辑的唯一维护位置；构建工作流会显式从 `main` checkout helper 源码，并从干净上游 tag checkout Xray-core。
- `windows-stable-v5968`、`windows-high-throughput-v5968`、`windows-weak-network-v5968` 只保留 profile 对应的触发工作流；它们调用 `main` 上的统一构建工作流，不维护补丁副本。
- 修改 `main` 的公共源码或构建流程后，会自动并行启动三个 profile 构建，并等待全部通过后校验、发布；失败时不会更新 Release。也可在 `main` 手动运行 `Publish Windows Profile Release` 的 `Run workflow` 重新构建。统一 Release：`v26.11.9-v5.9.73`；发布门禁检查三个 profile 最新成功构建来自相同 `main` 源码，并核对每个 ZIP 的 SHA-256。
- Release 必须包含三份带 profile 后缀的 ZIP 和三份 `.sha256` 文件。SHA-256 sidecar 需要与 ZIP 实际摘要一致。
- 旧 staging 分支 `windows-tcp-profiles-v5968` 的构建工作流已停用，不用于发布。

- patch.py：总入口、版本号 PATCH_VERSION、功能总开关
- patches/warp_suite.py：WARP/WireGuard 主逻辑（bind.go 收发双端64包批处理+穿透统计包装层启用ReadFromUDPAddrPort零分配批收/精确补记ReadCounter+批计数单锁+Send锁外预扫与批发送快路径(已补reserved)+链式全双工零锁+12MB UDP缓冲/激进RTT自适应握手竞速+影子换口与主动swapLocalUDP互斥/代际作废防互踩+过期Type2排空与FinalMask隔离+同口DATA-HEAL纯净Type1探活与ewmaRTT+180ms影子等待+TRICKLE-HEAL 45s防抖/50ms死口瞬救/双轨诱饵+纯净Type1交替握手/握手波次飞行保护防冷启动早产换口退避死循环/真实黑洞断流自愈消除YouTube误杀/禁用Type4重复包防重放丢弃与发包锁争抢/AmneziaWG式I1-I2-Type1-I3 QUIC多包握手伪装+活跃流5~12s紧凑非mod16混入与KeepAlive配对伴随、send.go 小TCP打散0~48B/UDP>160B 零冗余填充、netstack.go RFC8305 45ms极速DNS+450ms对冲/1.8s单次超时+220ms Happy Eyeballs+BatchSize=64批读+2048高吞吐队列+DNS(53)高优(FQ-CoDel 16包配额公平调度)+窗口跃迁安全CAKE式纯TCP ACK去重+QUIC FIFO零乱序+校验和预检型min(tun.MTU(),1280) TCP SYN MSS钳位+原生TCP连接、DNS对冲与SWR缓存+单双栈胜出IP置顶缓存、KeepAlive、gVisor LFN 512K保底/8M/6M/32M窗口+InitCwnd=64+Cubic0.85/C0.80/WEst7.5/FastConv0.96+HyStart防早退+8192队列+channel.Endpoint有界阻塞背压(12ms上限防死锁)+WireGuard 专用 gVisor 关闭 RACK/TLP（借鉴 Xray-core PR #5600，通用 gVisor 栈不变）、PR #7372）
- patches/files/wg_device/fast_rekey.go：WireGuard 快速重握（>=1.5s精确触发返回值对齐）、下行认证丢包率统计
- patches/files/proxy_wireguard/：WireGuard 独立组件（rx_batch_windows.go/unix.go 跨平台下行UDP无阻塞批量排空、tx_batch_linux.go/other.go 穿透统计包装层双栈安全64包sendmmsg批发送(精确补记WriteCounter)、ack_filter.go 窗口跃迁安全CAKE式纯TCP ACK去重、tcp_batch_conn.go 批读合并写单测组件（netstack已停用）、cps_decoy.go CPS/QUIC长短包诱饵与紧凑ACK混流伪装、ewma_health.go 健康度、route_watch_*.go Windows切网监听、zz_warp_v5914_test.go 单测）
- patches/tcp_lightweight.py + patches/files/proxy_tun/zz_warp_speed_test.go：内置轻量 TCP 栈高BDP激进调优(4MB/8MB窗+48MSS起步+类CUBIC 0.75x柔和退避/4倍追窗/RTO保底4MSS+500ms初始SYN RTO+SACK精准判损杜绝WAN单包乱序误降窗)、漫游唤醒卡死连接
- patches/dns_and_sockopt.py：外层 UDP DNS 补发、DNS 客户端排序补丁安装、Singleflight DoChan 隔离与正向乐观缓存刷新、DNS 防投毒防泄漏、多 IP 默认 Happy Eyeballs 竞速、WireGuard TCP 域名透传、PacketCounterConnection 穿透解包与批流量补记、全平台 7MB UDP 缓冲
- patches/files/app_dns/zz_dns_dedup.go：单条规则可直接决定结果时跳过分组；其他情况按 DNS 实例延迟计算等价客户端和默认回退顺序。仅 Debug 级别构造规则与服务器列表。每次查询仍调用当前域名匹配器，按规则顺序保留首个命中；有 IP 过滤的客户端独立处理，命中无过滤的专属规则后停止回退。
- patches/files/app_dns/zz_dns_dedup_test.go：去重、回退、日志、并发首次查询和切片隔离回归测试。在已打补丁的 Xray 根目录运行 `go test -race -run '^TestDNSClientDedup' ./app/dns`（Windows 需启用 CGO 并提供兼容编译器）。用 `go test -run '^$' -bench '^BenchmarkDNSClientDedup' -benchmem -cpu=1 -count=10 ./app/dns` 分别测量新建实例、真实匹配器单条命中与重复查询；结果只反映本地排序开销。
- patches/vpngate.py + patches/files/proxy_socks/vpngate_sstp.go：VPNGate 的 MS-SSTP、SoftEther SSL / SSL-UDP 加速
- patches/files/proxy_socks/vpngate_openvpn.go：VPNGate 的 OpenVPN TCP/UDP 引擎
- patches/core_tls.py + patches/files/transport_tls/record_fragment.go：Go TLS/x509 证书放行、SNI 分片(TCP_NODELAY防粘包)、VLESS 80 无TLS、gRPC 大窗口、WebSocket 64KB大缓冲、Hysteria2 BBR 修复(PR #7632/#7679)与链式 1200B MTU/禁PMTUD/15s保活、UDP 入站 64KB 会话缓冲(PR #7676)、UDP 10091 HUD
- patches/common.py：事务写入与通用辅助函数

## AI 修改规则
1. 每次收到用户现象或日志，先读本 README.md 定位对应的 1-2 个文件，严禁通读无关大文件。
2. 直接原地修改对应公共源码；功能变化时同步递增 patch.py 的 PATCH_VERSION。只有用户明确要求调整构建/发布流程时才修改 .github/workflows/；profile 分支仅保留触发工作流，不在分支维护源码。不要输出补丁脚本或新建前端文件。
3. 改完后只用 3 句话汇报改了什么，立刻停止。
4. package.json 已锁定为深色背景 3000 端口防空转保活，与 Xray 核心补丁 100% 解耦，严禁任何情况下的修改（不得改回白底、不得增删脚本或引入业务代码）。
5. 后续任何优化严禁破坏或回退下方「不可回退的已验证基线」，除非用户明确要求调整对应机制。

## 不可回退的已验证基线（V5.9.37 实测流畅锁定，严禁退化）
1. **握手波次防早产换口与退避保护（`patches/warp_suite.py`）**：`Send()` 遇到 Type 1 握手时必须在 `isWaveInFlight`（`hsStartAt < 4.5s`）期间禁止累加 `hsStreak`，防止 Wave 2 抢通误把首轮计成 `streak=2` 导致启动 2 秒强切端口与 12 秒静默退避；`hsStreak == 2` 换口冷却不得低于 6s。
2. **真实黑洞断流自愈防流媒体误杀（`patches/warp_suite.py`）**：严禁恢复按发收包比例触发的 `ratioTrickle`；`[WG-DATA-HEAL]`（2.8s）与 `[WG-TRICKLE-HEAL]`（5s）只要近期有有效下行载荷或收包（`wRx >= 1`），绝不允许触发换口重连，彻底杜绝油管/视频流突发 ACK 被误判黑洞。
3. **禁止 Type 4 数据包重复发包（`patches/warp_suite.py`）**：保持禁用 `maybeScheduleSmallDup` 重复发包机制，避免触发 WireGuard 远端 anti-replay 丢弃与发包互斥锁竞争。
4. **64 包批处理 + 2048 队列 + 45ms RFC 8305 DNS（`patches/warp_suite.py`）**：保持 `BatchSize() = 64`、`netTunQueue = 2048`、`priPackets = 256`（仅 DNS:53/ICMP/无载荷非FIN|RST控制包走高优，普通 UDP/QUIC 严格 FIFO）及双栈 DNS 45ms 补等上限。
5. **高 BDP TCP 抗乱序与柔和退避（`patches/tcp_lightweight.py` + `zz_warp_speed_test.go`）**：保持 Remote 隧道 4MB/8MB 窗口、48 MSS 起步、500ms 初始 SYN RTO、4x/1/8 追窗、0.75x 类 CUBIC 退避（RTO 保底 4 MSS）；**开启 SACK 时严禁 1~2 包批处理乱序（`<4*MSS` 需 `>=2` 段/字节，大流量突发需 `>=3` 个独立缺段或 `>=4*MSS`）或 `dupAcks >= 2` 触发减窗**（后续只允许进一步放宽乱序容忍，严禁改严或回退腰斩策略）。
6. **V5.9.58–V5.9.60 实测稳态基线（`patches/warp_suite.py` + `ack_filter.go` + `tx_batch_linux.go`）**：
   - `bind.Send` 批发送快路径必须在调用 `sendWGPacketBatch` 前先写入 WARP 3 字节 `reserved`；Linux `tx_batch_linux.go` 复用 `ipv4`/`ipv6.PacketConn` 并正确区分双栈地址族。
   - `netstack.go` 出站 TCP SYN MSS 钳位必须按 IP 头 `totalLen` 截断、仅匹配 `SYN,RST==SYN`、上限取 `min(tun.MTU(), 1280)`，并在改包前全量校验 TCP 伪首部校验和（遇到 offload/0 校验和直接跳过）；`ack_filter.go` 保留零窗恢复/缩窗信号与切片别名保护。
   - `netstack.go` 内置 DNS 对冲保持 `450ms`、单次超时 `1800ms`（适配 236~378ms 高延迟节点，避免误双发与早产超时）。
   - `writeWGPacket` 的同口 `DATA-HEAL` 探活强制走纯净 `Type 1`（冷启动/闲置仍保留双轨诱饵+纯净竞速）；`fromDataHeal` 的 `shadowWait` 至少为 `ewmaRTT+180ms`（上限 `650ms`）；`DATA-HEAL` 近期下行免杀窗 `3.5s`、`TRICKLE-HEAL` 阈值 `wTx>=48` 且距上次自愈/换口至少间隔 `45s`，防止健康端口反复误切。
7. **WireGuard gVisor 高负载恢复（V5.9.68）**：仅在 WireGuard 专用 gVisor 栈将 `TCPRecovery` 设为 `0`，关闭 RACK/TLP 的激进丢包恢复；SACK、Cubic、大窗口和批处理保持不变，通用 gVisor 栈不受影响。该策略借鉴 [Xray-core PR #5600](https://github.com/XTLS/Xray-core/pull/5600)，用于降低高负载/批处理乱序造成的错误恢复卡顿；真实丢包场景可能更依赖传统 RTO，需关注弱网恢复延迟。

