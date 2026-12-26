# 仓库模块导诊图（供 AI 快速定位，改代码前必读）

## Windows profile build and release

- 固定上游：XTLS/Xray-core `v26.12.22`；当前补丁版本：`V5.9.84`；目标平台：Windows amd64。
- `main` 是公共补丁源码、测试和构建逻辑的唯一维护位置。构建使用 [v26.12.22 对应的上游提交](https://github.com/XTLS/Xray-core/commit/cb0b20ee851d7fd68a903756b0c6ae3cd6486349)，校验三份产物的上游提交、`main` 提交和补丁指纹。
- `windows-stable-v5968`、`windows-high-throughput-v5968`、`windows-weak-network-v5968` 只保留 profile 对应的触发工作流；它们调用 `main` 上的统一构建工作流，不维护补丁副本。
- 修改 `main` 的公共源码或构建流程后，会自动并行启动三个 profile 构建，并等待全部通过后校验、发布；失败时不会更新 Release。也可在 `main` 手动运行 `Publish Windows Profile Release` 的 `Run workflow` 重新构建。统一 Release：`v26.12.22-v5.9.84`；发布门禁检查三个 profile 最新成功构建来自相同 `main` 源码，并核对每个 ZIP 的 SHA-256。
- Release 必须包含三份带 profile 后缀的 ZIP 和三份 `.sha256` 文件。SHA-256 sidecar 需要与 ZIP 实际摘要一致。
- 旧 staging 分支 `windows-tcp-profiles-v5968` 的构建工作流已停用，不用于发布。

## V5.9.84：修正 WireGuard 队尾候选预算

旧地址仍在握手、完整双栈刷新形成较长候选队列时，首波拨号提交后临时开放一个普通队尾位置，使第 7 个及更后候选保持约 4 秒的单次握手预算。该条件只对确认存在旧地址且候选数足够的长队列生效；短答案、普通刷新和原有四路拨号场景保持原并发上限。回归覆盖 2.1 秒慢握手、队尾第 7/10 个候选、取消、并发峰值和 fallback 令牌回收。

## V5.9.83：缩短 WireGuard 多地址建连等待

WireGuard 在首次双栈解析、近期缓存命中和单个旧地址被替换时，允许排在第 5 位的地址提前试连。首次试连快速报错时，发起者可顺延一个地址。只有确认连通后，同一次解析中符合条件的其他请求才使用该地址。每个隧道仍最多同时增加 8 路拨号，普通拨号名额独立计算。

旧地址仍在握手、最后四个候选可能占满剩余时间时，拆分其中一次拨号的时间预算，为队尾保留机会。代价是该次尝试可用的握手时间变短，试连也可能提高瞬时负载。`TestWGDialExtendedFallback` 和 `TestWGDialFallbackRefill` 覆盖并发、端口隔离、快速失败、取消、慢连接和队尾回退。模拟结果不代表公网下载速度。

## V5.9.82：减少 WireGuard 刷新地址时的排队

三个 Windows 版本优化 WireGuard 双栈缓存刷新时的 TCP 排队。当一个旧地址和三个新地址均无响应，完整 DNS 结果已替换旧地址且仍有候选时，允许一次额外尝试。相同查询、地址和端口的其他请求在该地址连通后才能使用额外名额。每个隧道最多同时增加 8 次拨号，不提前取消慢连接。该机制不改变 TCP 拥塞窗口、重传或 TLS 配置。

`TestWGDialSharedFallback` 模拟 24 个并发请求、备用地址迟到、原候选可用、慢握手、主动取消与全部无响应。额外拨号可能提高瞬时负载；虚拟时钟下的建连时间不代表公网带宽或播放效果。

## V5.9.81：减少 WireGuard 并发建连时的重复尝试和双栈等待

- 三个版本共用。共享 DNS 查询已返回首批地址时，后续 TCP 连接可优先尝试同一查询中刚连通的同端口地址。只调整当前候选顺序，保留地址族限制、缓存期限及四路并发上限。首选地址失效时立即接替；若它无响应，沿用 220–320 毫秒的自适应间隔。
- 将近期成功地址前移时，避免把另一地址族挤到第三位。双栈刷新期间，如果前三路都在等同一类地址、下一候选仍属该类且剩余时间充足，第四路最多额外预留 220 毫秒给另一类地址。
- `TestWGDialPendingBurst` 模拟 300 毫秒建连及另一类 DNS 延迟：第二批 24 个请求的拨号次数在首次解析时从 48 降到 24，缓存刷新时从 72 降到 24。`TestWGDialLateRefresh` 模拟可用地址在 850 毫秒返回：建连从 4.46 秒降到 1.09 秒；另一类 DNS 无响应且仅第四个地址可用时，从 900 毫秒增加到 1.12 秒。这些是虚拟时钟回归结果，公网表现取决于线路和节点。

## V5.9.80：合并明文 VLESS 补丁，修复重复注入

- 纳入 `patches/core_tls.py` 的明文 VLESS 处理。路由补丁识别并保留 `[ALLOW-PLAIN-VLESS]` 标记，继续执行 V5.9.79 的地址和端口校验。重复运行补丁不会重复插入校验。三个版本沿用 V5.9.79 的网络参数。
- **安全提示**：明文 VLESS 不提供链路加密。已有的出站 TLS 逻辑在未设置证书固定、`verifyPeerCertByName`、ECH 或自定义证书时可能跳过服务端证书验证。请优先使用加密传输并显式配置证书校验。

## V5.9.79：WireGuard 建连、并发域名解析与短请求丢包恢复

- 三版共用 `patches/files/proxy_wireguard/zz_wg_resolve.go` 和 `zz_wg_dial.go`。A/AAAA 首批结果仍只补等 35/45 毫秒，另一查询可在 3.5 秒总预算内继续，迟到地址可参与当前 TCP 拨号。默认间隔 220 毫秒、最多四路并发，明确失败后立即接替。指定 `tcp4` / `tcp6` 时只拨相应地址。
- 同一隧道同一域名共享解析。正常缓存 60–180 秒，查询部分超时时 5 秒后可重查。旧地址最多保留 10 分钟供刷新期间使用。缓存拨号持续 1 秒、三路已停滞且将占满最后一个名额、或所有候选失败时，可提前刷新一次，同域名 5 秒内限一次。等待解析时最迟在拨号开始后 1.2 秒解除第四路预留。获胜地址只在现有结果内前移，不覆盖新地址、不延长有效期。
- 5 秒内同域名、同 IP 和端口刚成功过，且没有待完成解析、剩余时间至少 2 秒时，第二路按上次建连时间加 20 毫秒启动，限制在 220–320 毫秒。模拟 300 毫秒建连时，24 个并发请求从 48 次拨号降至 24 次。若刚成功的地址突然无响应，备用地址最多多等 100 毫秒。
- 修正换端口时读循环可能错过已排队握手回包的问题。FinalMask 也可在退避结束后原端口唤醒，保留 12/22/35 秒退避。零握手超时时间的 TCP 拨号仍跟随请求取消。
- 移除持有已关闭 WireGuard 设备的全局注册表。认证后的下行丢包统计和锁归各自的设备所有，关闭时释放；空设备不会触发其他节点重握或取走其统计。删除已经停用的小包重复发送队列和后台任务。
- 仅 HighThroughput 远端轻量 TCP：协商时间戳及 SACK、有有效 RTT 样本、尾段已完整确认且前方恰缺一段时，等待至少四分之一最小 RTT 且至少 50 毫秒，再由既有定时器补发。保留拥塞响应、超时重传和 V5.9.78 的接收策略。
- `[WG-DIAL-SLOW]`：建立 TCP 用时至少 2 秒时每隧道最多每 5 秒记录一次。`initialDNS` 为拿到首批结果的等待，`total` 为解析加拨号耗时，`attempts` 为拨号次数，`lateIPs` 为后续新增候选数，`connected` 表示建连结果。该消息不写域名或地址，不统计 TLS 或媒体下载耗时。
- 回归：在打好补丁的上游根目录执行 `go test -count=1 -run '^TestWGDial|^TestWGBackoff|^TestWARPTCPShortGap|^TestNetTUNClientAndServer$' ./proxy/wireguard ./proxy/tun`。虚拟时钟用例验证指定的故障时序；网站端到端延迟仍受节点和服务端影响。

## V5.9.78 HighThroughput：WireGuard TCP 乱序重组与接收窗口修复

- 远端轻量栈收到跨越已有乱序片段的较长报文时，保留之前收到的内容，补入中间缺口和新增尾部，更新 SACK 范围。普通顺序收包不走合并分支。
- 开启动态窗口的连接按首次接收的字节数和累计 ACK 前进量中较小的一项采样。每次至少 24 KiB、间隔至少 1 ms；不把重复段或以前暂存的数据当作新到流量。连续慢速收包按相邻包的间隔判断停顿。
- 空闲超过 1 秒和 4 倍基准 RTT 两者中的较大值时，下次收到新数据重置估算，保留已经通告给对端的窗口右边界。切网时每条连接只清理自己的活跃记录。
- 离线回归：在打好补丁的上游根目录运行 `go test -count=1 -run '^TestWARPTCP' ./proxy/tun`。HighThroughput 专项覆盖重复和重叠数据、序号回绕、满队列、连续乱序下 ACK 的窗口字段和空闲复用。测试不衡量真实站点的加载时间。

## V5.9.77 HighThroughput：WireGuard 并发下载

- 图片和视频同时下载时，多个 TCP 连接可能在一次往返内填满下行队列。队列溢出后，即使时间线的请求已经到达服务端，HTTP/2 也可能要等缺失的 TCP 数据补齐才能继续交付。
- 只在 HighThroughput 远端轻量栈主动建连且协商窗口缩放后启用。首个确认包通告 68 KiB，之后每收到至少 24 KiB 连续数据，按隧道收包速度、最小 RTT 和最近活跃的下载连接估计接收窗口。每次最多翻倍，仍可用满 16 MiB 接收缓冲。每个栈只记录最近 4 个活跃流的编号和时间，无额外定时器。切网后重新采样。
- 保留 64 MSS 发送起步、SACK、尾包探测、WireGuard 自愈和 DNS 参数。Stable、WeakNetwork、普通本地 TUN 以及 UDP/QUIC 沿用原策略。部分线路完成整批媒体下载可能更慢。策略不识别网站，也无法单独调度同一 HTTP/2 连接内的不同请求。
- `patches/files/proxy_tun/zz_warp_download.go` 及对应测试：在打好补丁的上游根目录运行 `go test -run '^TestWARPTCPDownload' ./proxy/tun`。覆盖握手及版本隔离、序号回绕、零窗重开、并发分配、空闲恢复和漫游重置。

## V5.9.76 WireGuard 高延迟 TCP 恢复

- 三版按 SACK 缺口补发，减少乱序导致的连续重传；首个前进 ACK 提供可信的时间戳证据时，撤销误减窗。漫游后重新测量路径 RTT。
- 接收端加快单个连续 SACK 区间的生成，并限制乱序缓冲区复用的额外内存。三版继续使用下表的窗口和超时参数。
- HighThroughput 在协商 SACK 和时间戳后，对多段传输最后一个未确认的 PSH 段最多提前探测一次。已到期的重传超时优先。尾段晚到可能多发一段。
- 相比 V5.9.75，HighThroughput 在 240 ms RTT、12 MiB、18 次乱序的固定模拟中，重复发送从 6027 段降至 18 段，吞吐从 12.391 升至 15.710 Mbps。360 ms 满载场景最长接收间隔从 1491 增至 1613 ms。改善主要在发送方向，客户端升级不能保证公网下载更流畅。

## V5.9.75 多出站启动修复

v2rayN 会把路由指定的节点一起写进配置。若某个附加出站被上游的公网明文 VLESS 检查拒绝，V5.9.74 会在启动主节点前退出。V5.9.75 对路由规则通过 `outboundTag` 明确引用、且不在首位的此类出站保留原标签，使用无延迟的阻断规则替代其连接。其他出站可以继续运行。配置文件和路由顺序保持原样。

**看到 `[VLESS-BLOCKED]` 表示该出口不可用**。即使 `run -test` 显示 `Configuration OK`，命中该标签的 TCP、UDP 请求也会被阻断，不会自动改走主节点或直连。需要在两端配置匹配的加密才能恢复该出口。首个出站、无标签或未被规则引用的出站仍执行上游校验；TLS 设置错误、无效协议及其他配置错误仍会中止启动。

## 从 V5.9.73 升级

- **先备份配置和旧程序**。VLESS、VMess 的 `settings.vnext` 和 SOCKS、HTTP、Trojan、Shadowsocks 的 `settings.servers` 已移除。将单个服务器的 `address`、`port` 和对应账户字段直接写入 `settings`，多个服务器分别配置出站。顶层旧出站 `mux` 会被忽略；VLESS、VMess 请使用 `settings.multiplex`。
- 构建使用干净的 Go 1.27 工具链，不再改写 GOROOT。恢复上游证书验证和公网明文 VLESS 限制。请检查根证书、名称和加密设置；`xray.exe run -test -config config.json` 只检查配置，仍需验证实际连接。[回退到 V5.9.73](https://github.com/amydog33/amydog-auto-builder/releases/tag/v26.11.9-v5.9.73) 时请同时恢复旧配置。
- UDP 入站 64 KiB 会话缓冲、DNS singleflight 和 WireGuard 请求上下文隔离均由上游提供。保留服务器关闭时的取消机制，以及 DNS 2.6 秒共享查询预算、正向缓存刷新和 V5.9.73 排序策略。

| 版本 | TCP 窗口 / 大窗口 | 初始拥塞窗口 | 初始 SYN RTO | 中断容忍时间 |
| --- | --- | --- | --- | --- |
| Stable | 4 / 8 MiB | 48 MSS | 500 ms | 2 分钟 |
| High-Throughput | 8 / 16 MiB | 64 MSS | 500 ms | 2 分钟 |
| Weak-Network | 4 / 8 MiB | 10 MSS | 1 秒 | 4 分钟 |

## 补丁和测试入口

- patch.py：总入口、版本号 PATCH_VERSION、功能总开关
- patches/routed_vless.py + patches/files/infra_conf/：隔离受限的附加 VLESS 出站。验证 WireGuard / Hysteria2 主出站、原标签、默认出站校验和无条件阻断。运行 `go test -run '^Test(RoutedVLESS|UnconditionalBlockFastPath)' ./infra/conf ./proxy/freedom`。
- patches/compatibility.py + patches/test_compatibility.py：检查上游版本、依赖、原生功能、关键参数和 Go 模板。锚点缺失、重复或部分应用时停止构建。`go mod` 使用项目内的 `_gvisor_patched` 和 `_wg_patched` 副本。
- patches/warp_suite.py：WireGuard 批处理、队列、重握、切网、ACK 过滤和 MSS 限制。保留 34 秒默认 KeepAlive、12 MiB UDP 缓冲、35/45 ms 双栈等待、450 ms 对冲、1.8 秒单次 DNS 和 220 ms 连接竞速。gVisor 接收/发送/上限为 8/6/32 MiB，初始窗口 64 MSS，Cubic Beta 0.85、C 0.80、FastConv 0.96。WEst 系数沿用上一版实际生效的 3.0；旧文档中的 7.5 未匹配该依赖版本。
- patches/finalmask.py + patches/files/udphop/：在新 `FinalMask`、`MaskDialer` 接口上维护 [PR #7372](https://github.com/XTLS/Xray-core/pull/7372) 的本地适配，测试换端点、失败回退和并发写入。
- patches/files/wg_device/fast_rekey.go：WireGuard 快速重握（>=1.5s精确触发返回值对齐）、下行认证丢包率统计
- patches/files/proxy_wireguard/：WireGuard 独立组件（rx_batch_windows.go/unix.go 跨平台下行UDP无阻塞批量排空、tx_batch_linux.go/other.go 穿透统计包装层双栈安全64包sendmmsg批发送(精确补记WriteCounter)、ack_filter.go 窗口跃迁安全CAKE式纯TCP ACK去重、tcp_batch_conn.go 批读合并写单测组件（netstack已停用）、cps_decoy.go CPS/QUIC长短包诱饵与紧凑ACK混流伪装、ewma_health.go 健康度、route_watch_*.go Windows切网监听、zz_warp_v5914_test.go 单测）
- patches/tcp_lightweight.py + patches/files/proxy_tun/zz_warp_speed_test.go：轻量 TCP 栈按上表选择参数，测试起步窗口、SACK 乱序、重传退避和漫游恢复。`TestTCPLargeSegment` 使用 Go 虚拟时钟隔离高负载下的 ACK 计时偏差，保留上游发送规模和断言。
- patches/dns_and_sockopt.py：UDP DNS 补发、DNS 排序和正向缓存刷新、`transport/internet/dialer.go` 的 Happy Eyeballs、WireGuard TCP 域名透传、流量补记与 7 MiB UDP 缓冲。
- patches/files/app_dns/zz_dns_cache_test.go + zz_dns_loopback_test.go：测试共享查询的取消、超时、过期响应，以及本地 HTTP/2 DoH、QUIC DoQ 的证书校验、双栈查询和缓存命中。Windows CI 另测公网 DNS、ECH 和需要管理员权限的 WFP 过滤器；公网组失败时允许重试一次，仍失败则停止发布。
- patches/files/app_dns/zz_dns_dedup.go：单条规则可直接决定结果时跳过分组；其他情况按 DNS 实例延迟计算等价客户端和默认回退顺序。仅 Debug 级别构造规则与服务器列表。每次查询仍调用当前域名匹配器，按规则顺序保留首个命中；有 IP 过滤的客户端独立处理，命中无过滤的专属规则后停止回退。
- patches/files/app_dns/zz_dns_dedup_test.go：去重、回退、日志、并发首次查询和切片隔离回归测试。在已打补丁的 Xray 根目录运行 `go test -race -run '^TestDNSClientDedup' ./app/dns`（Windows 需启用 CGO 并提供兼容编译器）。用 `go test -run '^$' -bench '^BenchmarkDNSClientDedup' -benchmem -cpu=1 -count=10 ./app/dns` 分别测量新建实例、真实匹配器单条命中与重复查询；结果只反映本地排序开销。
- patches/vpngate.py + patches/files/proxy_socks/vpngate_sstp.go：VPNGate 的 MS-SSTP、SoftEther SSL / SSL-UDP 加速
- patches/files/proxy_socks/vpngate_openvpn.go：VPNGate 的 OpenVPN TCP/UDP 引擎
- patches/core_tls.py + patches/files/transport_tls/record_fragment.go：TLS 记录分片、gRPC 大窗口、WebSocket 64 KiB 缓冲、Hysteria2 BBR 修复（PR #7632/#7679）、链式连接 1200 B 初始包与 15 秒保活、UDP 10091 HUD。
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

