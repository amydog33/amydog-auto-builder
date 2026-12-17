//go:build windows

package wireguard

import (
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

var (
	modIphlpapi                = syscall.NewLazyDLL("iphlpapi.dll")
	procNotifyRouteChange2     = modIphlpapi.NewProc("NotifyRouteChange2")
	procCancelMibChangeNotify2 = modIphlpapi.NewProc("CancelMibChangeNotify2")
	routeCallbackOnce          sync.Once
	routeCallbackPtr           uintptr
	routeWatchNextID           atomic.Uintptr
	routeWatchRegistry         sync.Map // uintptr -> chan struct{}
)

func getRouteWatchCallback() uintptr {
	routeCallbackOnce.Do(func() {
		routeCallbackPtr = syscall.NewCallback(func(callerContext uintptr, _ uintptr, _ uintptr) uintptr {
			if v, ok := routeWatchRegistry.Load(callerContext); ok {
				ch := v.(chan struct{})
				select {
				case ch <- struct{}{}:
				default:
				}
			}
			return 0
		})
	})
	return routeCallbackPtr
}

// startWGRouteWatcher 监听 Windows IPv4/IPv6 路由变更（AF_UNSPEC=0），去抖 500ms 后回调。
func startWGRouteWatcher(closeCh <-chan struct{}, onChange func()) {
	if closeCh == nil || onChange == nil {
		return
	}
	if err := procNotifyRouteChange2.Find(); err != nil {
		return
	}
	if err := procCancelMibChangeNotify2.Find(); err != nil {
		return
	}
	evCh := make(chan struct{}, 1)
	id := routeWatchNextID.Add(1)
	routeWatchRegistry.Store(id, evCh)

	var handle uintptr
	cb := getRouteWatchCallback()
	r1, _, _ := procNotifyRouteChange2.Call(
		0,
		cb,
		id,
		0,
		uintptr(unsafe.Pointer(&handle)),
	)
	if r1 != 0 || handle == 0 {
		routeWatchRegistry.Delete(id)
		return
	}

	go func(h uintptr, ctxID uintptr) {
		defer func() {
			routeWatchRegistry.Delete(ctxID)
			_, _, _ = procCancelMibChangeNotify2.Call(h)
		}()
		graceUntil := time.Now().Add(3 * time.Second)
		var debounce *time.Timer
		var debounceC <-chan time.Time
		stopDebounce := func() {
			if debounce != nil {
				if !debounce.Stop() {
					select {
					case <-debounce.C:
					default:
					}
				}
				debounce = nil
				debounceC = nil
			}
		}
		defer stopDebounce()

		for {
			select {
			case <-closeCh:
				return
			case <-evCh:
				if time.Now().Before(graceUntil) {
					continue
				}
				if debounce == nil {
					debounce = time.NewTimer(500 * time.Millisecond)
					debounceC = debounce.C
				} else {
					debounce.Reset(500 * time.Millisecond)
				}
			case <-debounceC:
				debounce = nil
				debounceC = nil
				onChange()
			}
		}
	}(handle, id)
}
