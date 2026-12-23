package internet

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// [HE-FASTWIN-V5.9.22] 异步排空败者连接，避免 TcpRaceDial 等待慢节点 teardown 阻塞胜出连接
func drainRaceConns(resultCh <-chan *result, rem uint32) {
	for rem > 0 {
		r := <-resultCh
		rem--
		if r != nil && r.conn != nil {
			_ = r.conn.Close()
		}
	}
}

func TcpRaceDial(ctx context.Context, src net.Address, ips []net.IP, port net.Port, sockopt *SocketConfig, domain string) (net.Conn, error) {
	if len(ips) < 2 {
		panic("at least 2 ips is required to race dial")
	}

	prioritizeIPv6 := sockopt != nil && sockopt.DomainStrategy.PreferIP6() && !sockopt.DomainStrategy.PreferIP4()
	interleave := uint32(1)
	tryDelayMs := 120 * time.Millisecond
	maxConcurrentTry := uint32(4)
	if sockopt != nil && sockopt.HappyEyeballs != nil {
		prioritizeIPv6 = sockopt.HappyEyeballs.PrioritizeIpv6
		if sockopt.HappyEyeballs.Interleave > 0 {
			interleave = sockopt.HappyEyeballs.Interleave
		}
		if sockopt.HappyEyeballs.TryDelayMs > 0 {
			tryDelayMs = time.Duration(sockopt.HappyEyeballs.TryDelayMs) * time.Millisecond
		}
		if sockopt.HappyEyeballs.MaxConcurrentTry > 0 {
			maxConcurrentTry = sockopt.HappyEyeballs.MaxConcurrentTry
		}
	}

	ips = sortIPs(ips, prioritizeIPv6, interleave)
	newCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	resultCh := make(chan *result, len(ips))
	nextTryIndex := 0
	activeNum := uint32(0)
	timer := time.NewTimer(0)
	defer timer.Stop()
	errors.LogDebug(ctx, "happy eyeballs racing dial for ", domain, " with IPs ", ips)
	for {
		select {
		case <-ctx.Done():
			cancel()
			timer.Stop()
			if activeNum > 0 {
				go drainRaceConns(resultCh, activeNum)
			}
			return nil, ctx.Err()
		case r := <-resultCh:
			activeNum--
			select {
			case <-ctx.Done():
				cancel()
				timer.Stop()
				if r.conn != nil {
					r.conn.Close()
				}
				if activeNum > 0 {
					go drainRaceConns(resultCh, activeNum)
				}
				return nil, ctx.Err()
			default:
				if r.conn != nil {
					cancel()
					timer.Stop()
					errors.LogDebug(ctx, "happy eyeballs established connection for ", domain, " with IP ", ips[r.index])
					if activeNum > 0 {
						go drainRaceConns(resultCh, activeNum)
					}
					return r.conn, nil
				}
				if nextTryIndex < len(ips) {
					timer.Reset(0)
					continue
				}
				if activeNum == 0 {
					errors.LogDebugInner(ctx, r.err, "happy eyeballs no connection established for ", domain)
					return nil, r.err
				}
				timer.Stop()
				continue
			}

		case <-timer.C:
			if nextTryIndex == len(ips) || activeNum == maxConcurrentTry {
				timer.Stop()
				continue
			}
			go tcpTryDial(newCtx, src, sockopt, ips[nextTryIndex], port, nextTryIndex, resultCh)
			activeNum++
			nextTryIndex++
			if nextTryIndex == len(ips) || activeNum == maxConcurrentTry {
				timer.Stop()
			} else {
				timer.Reset(tryDelayMs)
			}
			continue
		}
	}
}
