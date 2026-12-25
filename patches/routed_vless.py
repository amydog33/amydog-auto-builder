"""Keep the primary outbound usable when an auxiliary route requires a blocked transport."""

from .common import checked_rewrite, install_go_dir, write_text_transaction


def patch_routed_vless():
    path = "infra/conf/xray.go"
    with open(path, encoding="utf-8") as f:
        source = f.read()
    check = 'return errors.New("vless without TLS or other encryption is prohibited unless the server address is a private IP or domain")'
    handler = 'if err := plainVLESSError(vlessCfg); err != nil {\n\t\t\t\treturn err\n\t\t\t}'
    # core_tls replaces the return with a marker it needs on subsequent runs.
    if "[ALLOW-PLAIN-VLESS]" in source:
        if source.count("[ALLOW-PLAIN-VLESS]") != 1 or check in source:
            raise RuntimeError(f"{path}: ambiguous plain VLESS check")
        check = "// [ALLOW-PLAIN-VLESS] 已解除公网无 TLS VLESS 限制"
        handler += "\n\t\t\t" + check
    guard = "if requiresTransportSecurity(&vlessCfg.Address) {\n\t\t\t"
    original = '''\tfor _, rawOutboundConfig := range outbounds {
\t\toc, err := rawOutboundConfig.Build()
\t\tif err != nil {'''
    guarded = '''\tfor i, rawOutboundConfig := range outbounds {
\t\toc, err := rawOutboundConfig.Build()
\t\tif err == errPublicPlainVLESS && i > 0 && routedTags[rawOutboundConfig.Tag] {
\t\t\toc = blockedVLESSOutbound(rawOutboundConfig.Tag)
\t\t} else if err != nil {'''
    security = '''\tif err := validateOutboundTransportSecurity(rawConfig, senderSettings); err != nil {
\t\treturn nil, err
\t}'''
    masque = '''\tif _, ok := ts.(*masque.ClientConfig); !ok && senderSettings.StreamSettings != nil && senderSettings.StreamSettings.ProtocolName == "masque" {
\t\treturn nil, errors.New("the masque transport can only be used by the masque outbound")
\t}'''
    updated = checked_rewrite(path, [
        # A protocol mismatch must fail before the one recoverable transport error.
        (security + "\n\n" + masque, masque + "\n\n" + security),
        (guard + check + "\n\t\t}", guard + handler + "\n\t\t}"),
        ('\tif c.RouterConfig != nil {',
         '\troutedTags := make(map[string]bool)\n\tif c.RouterConfig != nil {'),
        ('\t\tconfig.App = append(config.App, serial.ToTypedMessage(routerConfig))',
         '''\t\tfor _, rule := range routerConfig.Rule {
\t\t\tif tag := rule.GetTag(); tag != "" {
\t\t\t\troutedTags[tag] = true
\t\t\t}
\t\t}
\t\tconfig.App = append(config.App, serial.ToTypedMessage(routerConfig))'''),
        (original, guarded),
    ])
    install_go_dir("infra_conf", "infra/conf")
    write_text_transaction({path: updated})
