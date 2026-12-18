package main

import (
	"encoding/json"
	"strconv"
	"time"

	"core/state"
	t "core/tun"

	"github.com/metacubex/mihomo/log"
)

var runTime *time.Time

func startTun(fd int, mtu uint32) error {
	if !initialized {
		return errNotInit
	}
	if fd <= 0 {
		return errBadFD
	}
	tunMu.Lock()
	defer tunMu.Unlock()
	if currentConfig == nil {
		return errNoConfig
	}
	if tunListener != nil {
		_ = tunListener.Close()
		tunListener = nil
	}
	general := currentConfig.General.Tun
	listener, err := t.Start(fd, mtuOr(mtu, general.MTU), general.Device, general.Stack, general.DNSHijack)
	if err != nil {
		return err
	}
	tunListener = listener
	now := time.Now()
	runTime = &now
	log.Infoln("[TUN] attached fd %d", fd)
	return nil
}

func mtuOr(requested, configured uint32) uint32 {
	if requested > 0 {
		return requested
	}
	if configured > 0 {
		return configured
	}
	return 9000
}

func stopTun() {
	tunMu.Lock()
	defer tunMu.Unlock()
	if tunListener != nil {
		_ = tunListener.Close()
		tunListener = nil
	}
	runTime = nil
	removeProtectHook()
}

func setStateJSON(payload string) error {
	if err := json.Unmarshal([]byte(payload), state.CurrentState); err != nil {
		return err
	}
	return nil
}

func vpnOptionsJSON() string {
	tunMu.Lock()
	defer tunMu.Unlock()
	port := 0
	if currentConfig != nil {
		port = currentConfig.General.MixedPort
	}
	options := state.AndroidVpnOptions{
		Enable:           state.CurrentState.Enable,
		Port:             port,
		Ipv4Address:      firstNonEmpty(state.CurrentState.TunIp, state.DefaultIpv4Address),
		Ipv6Address:      state.GetIpv6Address(),
		AccessControl:    state.CurrentState.AccessControl,
		SystemProxy:      state.CurrentState.SystemProxy,
		AllowBypass:      state.CurrentState.AllowBypass,
		RouteAddress:     state.CurrentState.RouteAddress,
		BypassDomain:     state.CurrentState.BypassDomain,
		DnsServerAddress: state.GetDnsServerAddress(),
	}
	data, err := json.Marshal(options)
	if err != nil {
		return ""
	}
	return string(data)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func runTimeString() string {
	if runTime == nil {
		return ""
	}
	return strconv.FormatInt(runTime.UnixMilli(), 10)
}

func configInited() string {
	if currentConfig != nil {
		return "true"
	}
	return "false"
}

func setProcessMap(payload string) {
	var item ProcessMapItem
	if err := json.Unmarshal([]byte(payload), &item); err != nil {
		return
	}
	procMap.Store(item.Id, item.Value)
}

func markProtected(id int64) {
	fdMap.Store(id)
}

func startTunOrMark(fd int, mtu uint32) error {
	if fd == 0 {
		now := time.Now()
		runTime = &now
		return nil
	}
	return startTun(fd, mtu)
}
