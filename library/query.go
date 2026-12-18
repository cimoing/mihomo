package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"runtime"
	"sort"
	"strconv"
	"time"

	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/batch"
	"github.com/metacubex/mihomo/common/observable"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/mmdb"
	"github.com/metacubex/mihomo/component/profile/cachefile"
	"github.com/metacubex/mihomo/component/updater"
	"github.com/metacubex/mihomo/constant"
	cp "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/log"
	rp "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

var (
	delayBatch *batch.Batch[bool]
	logSub     observable.Subscription[log.Event]
)

func init() {
	created, _ := batch.New[bool](context.Background(), batch.WithConcurrencyNum[bool](50))
	delayBatch = created
}

func shutdownCore() {
	stopTun()
	stopInbound()
	executor.Shutdown()
	runtime.GC()
}

func forceGC() {
	runtime.GC()
}

func proxiesJSON() (string, error) {
	data, err := json.Marshal(tunnel.Proxies())
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func changeProxy(payload string) string {
	params := &ChangeProxyParams{}
	if err := json.Unmarshal([]byte(payload), params); err != nil {
		return err.Error()
	}
	if params.GroupName == nil || params.ProxyName == nil {
		return "group-name and proxy-name are required"
	}
	if err := selectProxy(*params.GroupName, *params.ProxyName); err != nil {
		return err.Error()
	}
	return ""
}

func setMode(mode string) error {
	var parsed tunnel.TunnelMode
	if err := parsed.UnmarshalText([]byte(mode)); err != nil {
		return err
	}
	tunnel.SetMode(parsed)
	return nil
}

func selectProxy(groupName, proxyName string) error {
	if groupName == "" {
		return errors.New("group is required")
	}
	group, ok := tunnel.Proxies()[groupName]
	if !ok {
		return errors.New("not found group")
	}
	selector, ok := group.Adapter().(selectAble)
	if !ok {
		return errors.New("group is not selectable")
	}
	if proxyName == "" {
		selector.ForceSet(proxyName)
		return nil
	}
	return selector.Set(proxyName)
}

type selectAble interface {
	Set(string) error
	ForceSet(name string)
}

func trafficJSON() string {
	up, down := statistic.DefaultManager.Now()
	data, _ := json.Marshal(map[string]int64{"up": up, "down": down})
	return string(data)
}

func totalTrafficJSON() string {
	up, down := statistic.DefaultManager.Total()
	data, _ := json.Marshal(map[string]int64{"up": up, "down": down})
	return string(data)
}

func resetTraffic() {
	statistic.DefaultManager.ResetStatistic()
}

func testDelay(payload string, done func(string)) {
	delayBatch.Go(payload, func() (bool, error) {
		params := &TestDelayParams{}
		if err := json.Unmarshal([]byte(payload), params); err != nil {
			done("")
			return false, nil
		}
		expected, err := utils.NewUnsignedRanges[uint16]("")
		if err != nil {
			done("")
			return false, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*time.Duration(params.Timeout))
		defer cancel()
		result := &Delay{Name: params.ProxyName, Value: -1}
		proxy := tunnel.Proxies()[params.ProxyName]
		if proxy != nil {
			delay, err := proxy.URLTest(ctx, constant.DefaultTestURL, expected)
			if err == nil && delay > 0 {
				result.Value = int32(delay)
			}
		}
		data, _ := json.Marshal(result)
		done(string(data))
		return false, nil
	})
}

func connectionsJSON() string {
	data, err := json.Marshal(statistic.DefaultManager.Snapshot())
	if err != nil {
		return ""
	}
	return string(data)
}

func closeConnections() {
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		_ = c.Close()
		return true
	})
}

func closeConnection(id string) bool {
	tracker := statistic.DefaultManager.Get(id)
	if tracker == nil {
		return false
	}
	_ = tracker.Close()
	return true
}

func externalProvidersJSON() string {
	list := make([]ExternalProvider, 0)
	for _, item := range externalProviders() {
		converted, err := toExternalProvider(item)
		if err != nil {
			continue
		}
		list = append(list, *converted)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	data, err := json.Marshal(list)
	if err != nil {
		return ""
	}
	return string(data)
}

func externalProviderJSON(name string) string {
	item, ok := externalProviders()[name]
	if !ok {
		return ""
	}
	converted, err := toExternalProvider(item)
	if err != nil {
		return ""
	}
	data, err := json.Marshal(converted)
	if err != nil {
		return ""
	}
	return string(data)
}

func externalProviders() map[string]cp.Provider {
	result := make(map[string]cp.Provider)
	for name, item := range tunnel.Providers() {
		if item.VehicleType() != cp.Compatible {
			result[name] = item
		}
	}
	for name, item := range tunnel.RuleProviders() {
		if item.VehicleType() != cp.Compatible {
			result[name] = item
		}
	}
	return result
}

func toExternalProvider(item cp.Provider) (*ExternalProvider, error) {
	switch providerItem := item.(type) {
	case *provider.ProxySetProvider:
		info := (*provider.SubscriptionInfo)(nil)
		if text := cachefile.Cache().GetSubscriptionInfo(providerItem.Name()); text != "" {
			info = provider.NewSubscriptionInfo(text)
		}
		return &ExternalProvider{
			Name:             providerItem.Name(),
			Type:             providerItem.Type().String(),
			VehicleType:      providerItem.VehicleType().String(),
			Count:            providerItem.Count(),
			UpdateAt:         providerItem.UpdatedAt(),
			Path:             providerItem.Vehicle().Path(),
			SubscriptionInfo: info,
		}, nil
	case *rp.RuleSetProvider:
		return &ExternalProvider{
			Name:        providerItem.Name(),
			Type:        providerItem.Type().String(),
			VehicleType: providerItem.VehicleType().String(),
			Count:       providerItem.Count(),
			UpdateAt:    providerItem.UpdatedAt(),
			Path:        providerItem.Vehicle().Path(),
		}, nil
	default:
		return nil, errors.New("not external provider")
	}
}

func sideLoadProvider(name string, data []byte) error {
	item, ok := externalProviders()[name]
	if !ok {
		return errors.New("external provider is not exist")
	}
	switch providerItem := item.(type) {
	case *provider.ProxySetProvider:
		_, _, err := providerItem.SideUpdate(data)
		return err
	case *rp.RuleSetProvider:
		_, _, err := providerItem.SideUpdate(data)
		return err
	default:
		return errors.New("not external provider")
	}
}

func updateProvider(name string) error {
	item, ok := externalProviders()[name]
	if !ok {
		return errors.New("external provider is not exist")
	}
	return item.Update()
}

func updateGeo(geoType, geoName string) error {
	_ = geoName
	switch geoType {
	case "MMDB":
		return updater.UpdateMMDB()
	case "ASN":
		return updater.UpdateASN()
	case "GeoIp":
		return updater.UpdateGeoIp()
	case "GeoSite":
		return updater.UpdateGeoSite()
	default:
		return errors.New("unknown geo type")
	}
}

func countryCode(ip string) string {
	if !mmdb.Verify(constant.Path.MMDB()) {
		return ""
	}
	codes := mmdb.IPInstance().LookupCode(net.ParseIP(ip))
	if len(codes) == 0 {
		return ""
	}
	return codes[0]
}

func memoryUsage() string {
	return strconv.FormatUint(statistic.DefaultManager.Memory(), 10)
}

func startLog(fn func(string)) {
	stopLog()
	sub := log.Subscribe()
	logSub = sub
	go func() {
		for event := range sub {
			if event.LogLevel < log.Level() {
				continue
			}
			payload, _ := json.Marshal(LogInfo{
				LogLevel: event.LogLevel.String(),
				Payload:  event.Payload,
				Time:     time.Now().Unix(),
			})
			fn(string(payload))
		}
	}()
}

func stopLog() {
	if logSub != nil {
		log.UnSubscribe(logSub)
		logSub = nil
	}
}
