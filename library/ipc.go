package main

import (
	"encoding/json"
	"net"
	"os"
	"strconv"

	"github.com/metacubex/mihomo/log"
)

type rpcType int

const (
	rpcTrafficNow rpcType = iota
	rpcTunnelState
	rpcTrafficTotal
	rpcProxyGroup
	rpcProviders
	rpcChangeProxy
	rpcHealthCheck
	rpcUpdateProvider
	rpcUploadProvider
	rpcConnections
	rpcCloseConnection
	rpcClearConnections
	rpcLoad
	rpcStart
	rpcStop
	rpcValidConfig
	rpcReset
	rpcCountry
	rpcGeo
	rpcRegisterMessage
	rpcRequestList
	rpcClearRequestList
	rpcSetLog
	rpcStopLog
	rpcVpnOptions
	rpcSetState
	rpcRunTime
	rpcConfigInited
	rpcInterfaces
)

type rpcRequest struct {
	Key    int     `json:"key"`
	Method rpcType `json:"method"`
	Params []any   `json:"params"`
}

type rpcResult struct {
	Key    int     `json:"key"`
	Method rpcType `json:"method"`
	Result string  `json:"result"`
	Error  string  `json:"error"`
}

func startIPC(path string) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		log.Warnln("[IPC] remove %s: %s", path, err.Error())
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		log.Errorln("[IPC] listen %s: %s", path, err.Error())
		return
	}
	log.Infoln("[IPC] listening on %s", path)
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Warnln("[IPC] accept: %s", err.Error())
			continue
		}
		go serveIPC(conn)
	}
}

func serveIPC(conn net.Conn) {
	defer conn.Close()
	buffer := make([]byte, 1024*64)
	n, err := conn.Read(buffer)
	if err != nil {
		return
	}
	var request rpcRequest
	if err := json.Unmarshal(buffer[:n], &request); err != nil {
		return
	}
	result := handleRPC(request)
	payload, _ := json.Marshal(result)
	_, _ = conn.Write(append(payload, []byte("EOF")...))
}

func handleRPC(request rpcRequest) rpcResult {
	result := rpcResult{Key: request.Key, Method: request.Method}
	switch request.Method {
	case rpcTrafficNow:
		result.Result = trafficJSON()
	case rpcTrafficTotal:
		result.Result = totalTrafficJSON()
	case rpcProviders:
		result.Result = externalProvidersJSON()
	case rpcConnections, rpcRequestList:
		result.Result = connectionsJSON()
	case rpcProxyGroup:
		payload, err := proxiesJSON()
		if err != nil {
			result.Error = err.Error()
		} else {
			result.Result = payload
		}
	case rpcCountry:
		result.Result = countryCode(rpcString(request, 0))
	case rpcClearRequestList:
		resetTraffic()
	case rpcCloseConnection:
		closeConnection(rpcString(request, 0))
	case rpcClearConnections:
		closeConnections()
	case rpcLoad:
		if err := guard(func() error { return applyJSON([]byte(rpcString(request, 0))) }); err != nil {
			result.Error = err.Error()
		}
	case rpcReset:
		forceGC()
	case rpcValidConfig:
		data, err := os.ReadFile(rpcString(request, 0))
		if err != nil {
			result.Error = err.Error()
			break
		}
		result.Result = validateConfig(data)
	case rpcGeo:
		if err := updateGeo(rpcString(request, 0), rpcString(request, 1)); err != nil {
			result.Error = err.Error()
		}
	case rpcUpdateProvider:
		if err := updateProvider(rpcString(request, 0)); err != nil {
			result.Error = err.Error()
		}
	case rpcUploadProvider:
		data, err := os.ReadFile(rpcString(request, 1))
		if err != nil {
			result.Error = err.Error()
			break
		}
		if err := sideLoadProvider(rpcString(request, 0), data); err != nil {
			result.Error = err.Error()
		}
	case rpcChangeProxy:
		body, _ := json.Marshal(map[string]string{
			"group-name": rpcString(request, 0),
			"proxy-name": rpcString(request, 1),
		})
		result.Result = changeProxy(string(body))
	case rpcHealthCheck:
		body, _ := json.Marshal(map[string]any{
			"proxy-name": rpcString(request, 0),
			"timeout":    rpcInt(request, 1),
		})
		done := make(chan string, 1)
		testDelay(string(body), func(value string) { done <- value })
		result.Result = <-done
	case rpcStart:
		if err := guard(func() error { return startTunOrMark(rpcInt(request, 0), 0) }); err != nil {
			result.Error = err.Error()
		}
	case rpcStop:
		stopTun()
	case rpcVpnOptions:
		result.Result = vpnOptionsJSON()
	case rpcSetState:
		if err := setStateJSON(rpcString(request, 0)); err != nil {
			result.Error = err.Error()
		}
	case rpcRunTime:
		result.Result = runTimeString()
	case rpcConfigInited:
		result.Result = configInited()
	default:
		result.Error = "unknown request"
	}
	return result
}

func rpcString(request rpcRequest, index int) string {
	if index >= len(request.Params) || request.Params[index] == nil {
		return ""
	}
	switch value := request.Params[index].(type) {
	case string:
		return value
	default:
		data, _ := json.Marshal(value)
		return string(data)
	}
}

func rpcInt(request rpcRequest, index int) int {
	if index >= len(request.Params) || request.Params[index] == nil {
		return 0
	}
	switch value := request.Params[index].(type) {
	case float64:
		return int(value)
	case string:
		parsed, _ := strconv.Atoi(value)
		return parsed
	case int:
		return value
	default:
		return 0
	}
}
