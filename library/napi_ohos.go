//go:build ohos && cgo

package main

import (
	"encoding/json"
	"strings"

	"core/state"

	napi "github.com/likuai2010/ohos-napi"
	"github.com/likuai2010/ohos-napi/entry"
	"github.com/likuai2010/ohos-napi/js"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/log"
)

func init() {
	entry.Export("initClash", js.AsCallback(napiInitClash))
	entry.Export("startTun", js.AsCallback(napiStartTun))
	entry.Export("setFdMap", js.AsCallback(napiSetFdMap))
	entry.Export("stopTun", js.AsCallback(napiStopTun))
	entry.Export("forceGc", js.AsCallback(napiForceGC))
	entry.Export("validateConfig", js.AsCallback(napiValidateConfig))
	entry.Export("updateConfig", js.AsCallback(napiUpdateConfig))
	entry.Export("getTraffic", js.AsCallback(napiTraffic))
	entry.Export("getTotalTraffic", js.AsCallback(napiTotalTraffic))
	entry.Export("resetTraffic", js.AsCallback(napiResetTraffic))
	entry.Export("getProxies", js.AsCallback(napiProxies))
	entry.Export("changeProxy", js.AsCallback(napiChangeProxy))
	entry.Export("asyncTestDelay", js.AsCallback(napiTestDelay))
	entry.Export("getConnections", js.AsCallback(napiConnections))
	entry.Export("closeConnections", js.AsCallback(napiCloseConnections))
	entry.Export("closeConnection", js.AsCallback(napiCloseConnection))
	entry.Export("updateExternalProvider", js.AsCallback(napiUpdateProvider))
	entry.Export("sideLoadExternalProvider", js.AsCallback(napiSideLoadProvider))
	entry.Export("getExternalProviders", js.AsCallback(napiProviders))
	entry.Export("getExternalProvider", js.AsCallback(napiProvider))
	entry.Export("getVpnOptions", js.AsCallback(napiVpnOptions))
	entry.Export("getCurrentProfileName", js.AsCallback(napiProfileName))
	entry.Export("setProcessMap", js.AsCallback(napiProcessMap))
	entry.Export("updateGeoData", js.AsCallback(napiGeo))
	entry.Export("startListener", js.AsCallback(napiStartListener))
	entry.Export("stopListener", js.AsCallback(napiStopListener))
	entry.Export("startIpc", js.AsCallback(napiStartIPC))
	entry.Export("updateDns", js.AsCallback(napiUpdateDNS))
	entry.Export("startLog", js.AsCallback(napiStartLog))
	entry.Export("stopLog", js.AsCallback(napiStopLog))
	entry.Export("getCountryCode", js.AsCallback(napiCountry))
	entry.Export("getMemory", js.AsCallback(napiMemory))
	entry.Export("setState", js.AsCallback(napiSetState))
	entry.Export("registerMessage", js.AsCallback(napiRegisterMessage))
	entry.Export("getRequestList", js.AsCallback(napiGetRequestList))
	entry.Export("clearRequestList", js.AsCallback(napiClearRequestList))
}

var messageHandler js.TsFunc

func napiInitClash(env js.Env, this js.Value, args []js.Value) any {
	home, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	if err := ensureHome(home); err != nil {
		setError(err)
		return false
	}
	initialized = true
	return true
}

func napiStartTun(env js.Env, this js.Value, args []js.Value) any {
	tunFd, _ := napi.GetValueInt32(env.Env, args[0].Value)
	callback := env.CreateThreadsafeFunction(args[1], "startTun")
	useAsyncProtect(func(item Fd) {
		callback.Call(env.ValueOf(item.Id), env.ValueOf(item.Value))
	})
	go func() {
		_ = guard(func() error { return startTunOrMark(int(tunFd), 0) })
	}()
	return nil
}

func napiSetFdMap(env js.Env, this js.Value, args []js.Value) any {
	id, _ := napi.GetValueInt32(env.Env, args[0].Value)
	markProtected(int64(id))
	return nil
}

func napiStopTun(env js.Env, this js.Value, args []js.Value) any {
	stopTun()
	return nil
}

func napiForceGC(env js.Env, this js.Value, args []js.Value) any {
	forceGC()
	return nil
}

func napiValidateConfig(env js.Env, this js.Value, args []js.Value) any {
	payload, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	promise := env.NewPromise()
	go func() { promise.Resolve(validateConfig([]byte(payload))) }()
	return promise
}

func napiUpdateConfig(env js.Env, this js.Value, args []js.Value) any {
	payload, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	promise := env.NewPromise()
	go func() {
		err := guard(func() error { return applyJSON([]byte(payload)) })
		if err != nil {
			promise.Resolve(err.Error())
			return
		}
		promise.Resolve("")
	}()
	return promise
}

func napiProxies(env js.Env, this js.Value, args []js.Value) any {
	payload, err := proxiesJSON()
	if err != nil {
		return ""
	}
	return payload
}

func napiChangeProxy(env js.Env, this js.Value, args []js.Value) any {
	payload, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	promise := env.NewPromise()
	go func() { promise.Resolve(changeProxy(payload)) }()
	return promise
}

func napiTraffic(env js.Env, this js.Value, args []js.Value) any {
	return trafficJSON()
}

func napiTotalTraffic(env js.Env, this js.Value, args []js.Value) any {
	return totalTrafficJSON()
}

func napiResetTraffic(env js.Env, this js.Value, args []js.Value) any {
	resetTraffic()
	return nil
}

func napiTestDelay(env js.Env, this js.Value, args []js.Value) any {
	payload, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	promise := env.NewPromise()
	testDelay(payload, func(value string) { promise.Resolve(value) })
	return promise
}

func napiConnections(env js.Env, this js.Value, args []js.Value) any {
	return connectionsJSON()
}

func napiCloseConnections(env js.Env, this js.Value, args []js.Value) any {
	closeConnections()
	return true
}

func napiCloseConnection(env js.Env, this js.Value, args []js.Value) any {
	id, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	return closeConnection(id)
}

func napiProviders(env js.Env, this js.Value, args []js.Value) any {
	return externalProvidersJSON()
}

func napiProvider(env js.Env, this js.Value, args []js.Value) any {
	name, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	return externalProviderJSON(name)
}

func napiUpdateProvider(env js.Env, this js.Value, args []js.Value) any {
	name, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	promise := env.NewPromise()
	go func() {
		if err := updateProvider(name); err != nil {
			promise.Resolve(err.Error())
			return
		}
		promise.Resolve("")
	}()
	return promise
}

func napiSideLoadProvider(env js.Env, this js.Value, args []js.Value) any {
	name, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	data, _ := napi.GetValueStringUtf8(env.Env, args[1].Value)
	promise := env.NewPromise()
	go func() {
		if err := sideLoadProvider(name, []byte(data)); err != nil {
			promise.Resolve(err.Error())
			return
		}
		promise.Resolve("")
	}()
	return promise
}

func napiGeo(env js.Env, this js.Value, args []js.Value) any {
	geoType, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	geoName, _ := napi.GetValueStringUtf8(env.Env, args[1].Value)
	promise := env.NewPromise()
	go func() {
		if err := updateGeo(geoType, geoName); err != nil {
			promise.Resolve(err.Error())
			return
		}
		promise.Resolve("")
	}()
	return promise
}

func napiVpnOptions(env js.Env, this js.Value, args []js.Value) any {
	return vpnOptionsJSON()
}

func napiProfileName(env js.Env, this js.Value, args []js.Value) any {
	if state.CurrentState == nil {
		return ""
	}
	return state.CurrentState.CurrentProfileName
}

func napiProcessMap(env js.Env, this js.Value, args []js.Value) any {
	payload, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	setProcessMap(payload)
	return ""
}

func napiStartListener(env js.Env, this js.Value, args []js.Value) any {
	return guard(startInbound) == nil
}

func napiStopListener(env js.Env, this js.Value, args []js.Value) any {
	stopInbound()
	return true
}

func napiStartIPC(env js.Env, this js.Value, args []js.Value) any {
	path, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	go startIPC(path)
	return ""
}

func napiUpdateDNS(env js.Env, this js.Value, args []js.Value) any {
	dnsList, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	promise := env.NewPromise()
	go func() {
		log.Infoln("[DNS] updateDns %s", dnsList)
		dns.UpdateSystemDNS(strings.Split(dnsList, ","))
		dns.FlushCacheWithDefaultResolver()
		promise.Resolve(nil)
	}()
	return promise
}

func napiStartLog(env js.Env, this js.Value, args []js.Value) any {
	callback := env.CreateThreadsafeFunction(args[0], "startLog")
	startLog(func(value string) {
		callback.Call(env.ValueOf("startLog"), env.ValueOf(value))
	})
	return nil
}

func napiStopLog(env js.Env, this js.Value, args []js.Value) any {
	stopLog()
	return nil
}

func napiCountry(env js.Env, this js.Value, args []js.Value) any {
	ip, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	promise := env.NewPromise()
	go func() { promise.Resolve(countryCode(ip)) }()
	return promise
}

func napiMemory(env js.Env, this js.Value, args []js.Value) any {
	promise := env.NewPromise()
	go func() { promise.Resolve(memoryUsage()) }()
	return promise
}

func napiSetState(env js.Env, this js.Value, args []js.Value) any {
	payload, _ := napi.GetValueStringUtf8(env.Env, args[0].Value)
	if err := json.Unmarshal([]byte(payload), state.CurrentState); err != nil {
		setError(err)
	}
	return nil
}

func napiRegisterMessage(env js.Env, this js.Value, args []js.Value) any {
	messageHandler = env.CreateThreadsafeFunction(args[0], "messageTsfn")
	return nil
}

func napiGetRequestList(env js.Env, this js.Value, args []js.Value) any {
	return "[]"
}

func napiClearRequestList(env js.Env, this js.Value, args []js.Value) any {
	return ""
}
