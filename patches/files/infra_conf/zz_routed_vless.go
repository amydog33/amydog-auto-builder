package conf

import (
	"context"
	"fmt"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/proxy/freedom"
)

// Compare by identity: no other build or transport error qualifies for isolation.
var errPublicPlainVLESS = errors.New("vless without TLS or other encryption is prohibited unless the server address is a private IP or domain")

func plainVLESSError(c *VLessOutboundConfig) error {
	// requiresTransportSecurity also returns true for a missing address.
	a := c.Address.Address
	if a == nil || a.String() == "" || (a.Family().IsIP() && a.IP().IsUnspecified()) || c.Port == 0 {
		return errors.New("invalid VLESS server address or port")
	}
	errors.LogWarning(context.Background(), fmt.Sprintf("[VLESS-PLAIN] outbound %s:%d plain VLESS allowed without TLS", a.String(), c.Port))
	return nil
}

func blockedVLESSOutbound(tag string) *configpb.OutboundHandlerConfig {
	errors.LogWarningInner(context.Background(), errPublicPlainVLESS,
		"[VLESS-BLOCKED] outbound ", tag, " disabled; matching traffic is blocked. Configure encryption on both peers.")
	// Keep the original tag so the dispatcher cannot fall back to the default
	// outbound. Never copy the original dialerProxy: it disables Freedom's firewall.
	return &configpb.OutboundHandlerConfig{
		Tag:            tag,
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{}),
		ProxySettings: serial.ToTypedMessage(&freedom.Config{
			Firewall: []*freedom.FirewallConfig{{
				Action:   freedom.RuleAction_Block,
				Delay:    &freedom.Range{},
				LogLevel: log.Severity_Warning.Enum(),
			}},
		}),
	}
}
