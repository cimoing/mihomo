package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/hub"
	"github.com/metacubex/mihomo/hub/route"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel"
)

func applyText(text string) error {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return fmt.Errorf("config is empty")
	}
	if strings.HasPrefix(trimmed, "{") {
		return applyJSON([]byte(trimmed))
	}
	return applyYAML([]byte(trimmed))
}

func applyYAML(buf []byte) error {
	raw, err := config.UnmarshalRawConfig(buf)
	if err != nil {
		return err
	}
	return applyRaw(raw)
}

func applyJSON(buf []byte) error {
	params := &GenerateConfigParams{}
	if err := json.Unmarshal(buf, params); err != nil {
		return err
	}
	configParams = params.Params
	var raw *config.RawConfig
	if params.ProfileId == "" {
		copied := params.Config
		raw = &copied
	} else {
		raw = decorateConfig(params.ProfileId, params.Config)
	}
	return applyRaw(raw)
}

func applyRaw(raw *config.RawConfig) error {
	if !initialized {
		return errNotInit
	}
	prepareRaw(raw)
	cfg, err := config.ParseRawConfig(raw)
	if err != nil {
		return err
	}
	mu.Lock()
	defer mu.Unlock()
	if configParams.IsPatch && currentConfig != nil {
		currentConfig = cfg
		patchRuntime(cfg)
	} else {
		currentConfig = cfg
		hub.ApplyConfig(cfg)
		applySelected()
	}
	return startInbound()
}

func decorateConfig(profileID string, patch config.RawConfig) *config.RawConfig {
	raw := readProfile(profileID)
	overwriteConfig(raw, patch)
	return raw
}

func readProfile(id string) *config.RawConfig {
	path := filepath.Join(constantHome(), "profiles", id+".yaml")
	buf, err := os.ReadFile(path)
	if err != nil {
		log.Errorln("[Config] profile %s is not exist", id)
		return config.DefaultRawConfig()
	}
	raw, err := config.UnmarshalRawConfig(buf)
	if err != nil {
		log.Errorln("[Config] unmarshal profile %s: %s", id, err.Error())
		return config.DefaultRawConfig()
	}
	providers := filepath.Join(constantHome(), "providers", id)
	for _, mapping := range raw.ProxyProvider {
		if value, ok := mapping["path"].(string); ok {
			mapping["path"] = filepath.Join(providers, value)
		}
	}
	for _, mapping := range raw.RuleProvider {
		if value, ok := mapping["path"].(string); ok {
			mapping["path"] = filepath.Join(providers, value)
		}
	}
	return raw
}

func constantHome() string {
	return homeDir()
}

func overwriteConfig(target *config.RawConfig, patch config.RawConfig) {
	target.ExternalController = patch.ExternalController
	target.ExternalUI = ""
	target.ExternalUIURL = ""
	target.Interface = ""
	target.TCPConcurrent = patch.TCPConcurrent
	target.UnifiedDelay = patch.UnifiedDelay
	target.IPv6 = patch.IPv6
	target.LogLevel = patch.LogLevel
	target.Port = 0
	target.SocksPort = 0
	target.KeepAliveInterval = patch.KeepAliveInterval
	target.MixedPort = patch.MixedPort
	target.FindProcessMode = patch.FindProcessMode
	target.AllowLan = patch.AllowLan
	target.Mode = patch.Mode
	target.Tun.Device = patch.Tun.Device
	target.Tun.DNSHijack = patch.Tun.DNSHijack
	target.Tun.Stack = patch.Tun.Stack
	target.Tun.MTU = patch.Tun.MTU
	target.GeodataLoader = patch.GeodataLoader
	target.Profile.StoreSelected = false
	target.GeoXUrl = patch.GeoXUrl
	target.GlobalUA = patch.GlobalUA
	if patch.Sniffer.Enable {
		target.Sniffer = patch.Sniffer
	}
	for key, value := range patch.Hosts {
		target.Hosts[key] = value
	}
	if configParams.OverrideDns {
		target.DNS = patch.DNS
	} else if !target.DNS.Enable {
		target.DNS.Enable = true
	}
	overrideRules(&target.Rule)
}

func overrideRules(rules *[]string) {
	target := ""
	for _, line := range *rules {
		parts := splitRule(line)
		if len(parts) == 2 && stringsEqualFold(parts[0], "MATCH") {
			target = parts[1]
			break
		}
	}
	if target == "" {
		return
	}
	extra := []string{
		"DOMAIN,ipinfo.io," + target,
		"DOMAIN,ipapi.co," + target,
		"DOMAIN,api.ip.sb," + target,
		"DOMAIN,ipwho.is," + target,
	}
	*rules = append(extra, *rules...)
}

func splitRule(line string) []string {
	parts := stringsFields(line)
	if len(parts) == 1 {
		return splitComma(line)
	}
	return parts
}

func patchRuntime(cfg *config.Config) {
	general := cfg.General
	controller := cfg.Controller
	tls := cfg.TLS
	tunnel.SetSniffing(general.Sniffing)
	tunnel.SetFindProcessMode(general.FindProcessMode)
	dialer.SetTcpConcurrent(general.TCPConcurrent)
	dialer.DefaultInterface.Store(general.Interface)
	adapter.UnifiedDelay.Store(general.UnifiedDelay)
	tunnel.SetMode(general.Mode)
	log.SetLevel(general.LogLevel)
	resolver.DisableIPv6 = !general.IPv6
	route.ReCreateServer(&route.Config{
		Addr:           controller.ExternalController,
		TLSAddr:        controller.ExternalControllerTLS,
		UnixAddr:       controller.ExternalControllerUnix,
		PipeAddr:       controller.ExternalControllerPipe,
		RoutingMark:    controller.ExternalControllerRoutingMark,
		Secret:         controller.Secret,
		Certificate:    tls.Certificate,
		PrivateKey:     tls.PrivateKey,
		ClientAuthType: tls.ClientAuthType,
		ClientAuthCert: tls.ClientAuthCert,
		EchKey:         tls.EchKey,
		DohServer:      controller.ExternalDohServer,
		IsDebug:        general.LogLevel == log.DEBUG,
		Cors: route.Cors{
			AllowOrigins:        controller.Cors.AllowOrigins,
			AllowPrivateNetwork: controller.Cors.AllowPrivateNetwork,
		},
	})
}

func applySelected() {
	mapping := configParams.SelectedMap
	if len(mapping) == 0 {
		return
	}
	for name, proxy := range tunnel.Proxies() {
		selector, ok := proxy.Adapter().(outboundgroup.SelectAble)
		if !ok {
			continue
		}
		selected, exist := mapping[name]
		if !exist {
			continue
		}
		selector.ForceSet(selected)
	}
}

func validateConfig(buf []byte) string {
	if _, err := config.UnmarshalRawConfig(buf); err != nil {
		return err.Error()
	}
	return ""
}

func stringsFields(line string) []string {
	return strings.Fields(line)
}

func splitComma(line string) []string {
	parts := strings.Split(line, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func stringsEqualFold(left, right string) bool {
	return strings.EqualFold(left, right)
}

func homeDir() string {
	return configHome()
}
