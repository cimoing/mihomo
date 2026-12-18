package tun

import (
	"net"
	"net/netip"

	"core/state"

	"github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel"
)

// Start 把 HarmonyOS VpnConnection 交来的 TUN 描述符交给 mihomo 用户态协议栈。
// 路由由系统 VPN 配置，这里关闭 auto-route，避免再去改宿主机路由表。
func Start(fd int, mtu uint32, device string, stack constant.TUNStack, dnsHijack []string) (*sing_tun.Listener, error) {
	if device == "" {
		device = "tun0"
	}
	if stack == constant.TunSystem {
		log.Warnln("[TUN] system stack cannot own a HarmonyOS VPN fd, use gVisor")
		stack = constant.TunGvisor
	}
	if mtu == 0 {
		mtu = 9000
	}

	var prefix4 []netip.Prefix
	if parsed, err := netip.ParsePrefix(state.CurrentState.TunIp); err == nil {
		prefix4 = append(prefix4, parsed)
	} else {
		parsed, err = netip.ParsePrefix(state.DefaultIpv4Address)
		if err != nil {
			return nil, err
		}
		prefix4 = append(prefix4, parsed)
	}

	var prefix6 []netip.Prefix
	if state.CurrentState.Ipv6 {
		parsed, err := netip.ParsePrefix(state.DefaultIpv6Address)
		if err != nil {
			return nil, err
		}
		prefix6 = append(prefix6, parsed)
	}

	if len(dnsHijack) == 0 {
		dnsHijack = []string{net.JoinHostPort(state.GetDnsServerAddress(), "53")}
	}

	options := LC.Tun{
		Enable:              true,
		Device:              device,
		Stack:               stack,
		DNSHijack:           dnsHijack,
		AutoRoute:           false,
		AutoDetectInterface: false,
		Inet4Address:        prefix4,
		Inet6Address:        prefix6,
		MTU:                 mtu,
		FileDescriptor:      fd,
	}

	listener, err := sing_tun.New(options, tunnel.Tunnel)
	if err != nil {
		log.Errorln("[TUN] start error: %s", err.Error())
		return nil, err
	}
	return listener, nil
}
