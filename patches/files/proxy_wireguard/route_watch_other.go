//go:build !windows

package wireguard

func startWGRouteWatcher(closeCh <-chan struct{}, onChange func()) {
	_ = closeCh
	_ = onChange
}
