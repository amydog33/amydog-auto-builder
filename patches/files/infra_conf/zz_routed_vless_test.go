package conf_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/proxy/wireguard"
	"google.golang.org/protobuf/proto"
)

const (
	routeAux = `"routing":{"rules":[{"domain":["full:example.invalid"],"outboundTag":"aux"}]}`
	plainAux = `{"tag":"aux","protocol":"vless","settings":{"address":"192.0.2.10","port":80,"id":"90fe7bba-7785-406b-8450-7355a8f29e37","encryption":"none"},"streamSettings":{"network":"ws"}}`
	wgMain   = `{"tag":"proxy","protocol":"wireguard","settings":{"secretKey":"` +
		`0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","peers":[{"publicKey":"` +
		`123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0","endpoint":"[2001:db8::2]:2048"}]}}`
	hyMain = `{"tag":"proxy","protocol":"hysteria","settings":{"version":2,"address":"192.0.2.1","port":443},"streamSettings":{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2,"auth":"test"}}}`
)

func buildRoutedConfig(t *testing.T, routing string, outbounds ...string) (*configpb.Config, error) {
	t.Helper()
	var c conf.Config
	if routing != "" {
		routing += ","
	}
	if err := json.Unmarshal([]byte(`{`+routing+`"outbounds":[`+strings.Join(outbounds, ",")+`]}`), &c); err != nil {
		t.Fatal(err)
	}
	return c.Build()
}

func TestRoutedVLESSIsolation(t *testing.T) {
	for _, tc := range []struct {
		name, main string
		want       proto.Message
	}{
		{"wireguard", wgMain, &wireguard.DeviceConfig{}},
		{"hysteria2", hyMain, &hysteria.ClientConfig{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aux := strings.Replace(plainAux, `"network":"ws"`, `"network":"ws","sockopt":{"dialerProxy":"proxy"}`, 1)
			cfg, err := buildRoutedConfig(t, routeAux, tc.main, `{"tag":"direct","protocol":"freedom"}`, aux)
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.Outbound) != 3 || cfg.Outbound[0].Tag != "proxy" || cfg.Outbound[0].ProxySettings.Type != serial.GetMessageType(tc.want) || cfg.Outbound[1].Tag != "direct" || cfg.Outbound[2].Tag != "aux" {
				t.Fatal("unexpected outbound order, tags or primary protocol")
			}
			var routing router.Config
			for _, app := range cfg.App {
				if app.Type == serial.GetMessageType(&routing) {
					if err := proto.Unmarshal(app.Value, &routing); err != nil {
						t.Fatal(err)
					}
				}
			}
			if len(routing.Rule) != 1 || routing.Rule[0].GetTag() != "aux" {
				t.Fatal("rule must still select aux")
			}
			if !proto.Equal(cfg.Outbound[2].SenderSettings, serial.ToTypedMessage(&proxyman.SenderConfig{})) {
				t.Fatal("retained original sender settings")
			}
			p, err := cfg.Outbound[2].ProxySettings.GetInstance()
			f, ok := p.(*freedom.Config)
			if err != nil || !ok || len(f.Firewall) != 1 {
				t.Fatal("missing blocking firewall")
			}
			r := f.Firewall[0]
			if r.Action != freedom.RuleAction_Block || r.Delay == nil || r.Delay.Max != 0 || r.Delay.Min != 0 || len(r.Networks) != 0 || r.PortList != nil || len(r.Ip) != 0 {
				t.Fatal("block must be immediate and unconditional")
			}
		})
	}
}

func TestRoutedVLESSValidation(t *testing.T) {
	for _, tc := range []struct {
		name, routing string
		outbounds     []string
		want          string
	}{
		{"only", "", []string{plainAux}, "vless without TLS"},
		{"default", routeAux, []string{plainAux, wgMain}, "vless without TLS"},
		{"unreferenced", "", []string{wgMain, plainAux}, "vless without TLS"},
		{"different tag", routeAux, []string{wgMain, strings.Replace(plainAux, `"aux"`, `"another"`, 1)}, "vless without TLS"},
		{"untagged", routeAux, []string{wgMain, strings.Replace(plainAux, `"aux"`, `""`, 1)}, "vless without TLS"},
		{"missing address", routeAux, []string{wgMain, strings.Replace(plainAux, `"address":"192.0.2.10",`, "", 1)}, "address or port"},
		{"unspecified address", routeAux, []string{wgMain, strings.Replace(plainAux, "192.0.2.10", "::", 1)}, "address or port"},
		{"missing port", routeAux, []string{wgMain, strings.Replace(plainAux, `"port":80,`, "", 1)}, "address or port"},
		{"invalid transport", routeAux, []string{wgMain, strings.Replace(plainAux, `"ws"`, `"masque"`, 1)}, "masque transport"},
		{"balancer tag only", strings.Replace(routeAux, "outboundTag", "balancerTag", 1), []string{wgMain, plainAux}, "vless without TLS"},
		{"invalid encryption", routeAux, []string{wgMain, strings.Replace(plainAux, `"none"`, `"invalid"`, 1)}, "unsupported"},
		{"invalid TLS", routeAux, []string{wgMain, strings.Replace(plainAux, `"network":"ws"`, `"security":"tls","tlsSettings":{"allowInsecure":true}`, 1)}, "allowInsecure"},
		{"trojan", routeAux, []string{wgMain, `{"tag":"aux","protocol":"trojan","settings":{"address":"192.0.2.1","port":80,"password":"test"}}`}, "trojan without TLS"},
		{"later error", routeAux, []string{wgMain, plainAux, `{"protocol":"unknown","tag":"broken"}`}, "broken"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildRoutedConfig(t, tc.routing, tc.outbounds...); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
	for _, aux := range []string{
		strings.Replace(plainAux, `"network":"ws"`, `"network":"ws","security":"tls"`, 1),
		strings.Replace(plainAux, "192.0.2.10", "127.0.0.1", 1),
	} {
		cfg, err := buildRoutedConfig(t, routeAux, wgMain, aux)
		if err != nil || cfg.Outbound[1].ProxySettings.Type != serial.GetMessageType(&outbound.Config{}) {
			t.Fatalf("valid VLESS changed: %v", err)
		}
	}
}
