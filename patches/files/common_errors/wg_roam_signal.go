package errors

import "sync/atomic"

// WGRoamGen 在 WireGuard 切换本地 UDP 端口时递增，供内层隧道触发预热热切与 TCP 僵尸唤醒
var WGRoamGen atomic.Uint64
