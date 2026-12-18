package state

// VPN 地址与 ClashBox 的默认网段一致。ArkTS 侧创建 VpnConnection 时使用同一组地址。
var (
	DefaultIpv4Address = "172.19.0.1/30"
	DefaultDnsAddress  = "172.19.0.2"
	DefaultIpv6Address = "fdfe:dcba:9876::1/126"
)

type AccessControl struct {
	Mode              string   `json:"mode"`
	AcceptList        []string `json:"acceptList"`
	RejectList        []string `json:"rejectList"`
	IsFilterSystemApp bool     `json:"isFilterSystemApp"`
}

type AndroidVpnRawOptions struct {
	Enable        bool           `json:"enable"`
	AccessControl *AccessControl `json:"accessControl"`
	AllowBypass   bool           `json:"allowBypass"`
	SystemProxy   bool           `json:"systemProxy"`
	RouteAddress  []string       `json:"routeAddress"`
	Ipv6          bool           `json:"ipv6"`
	BypassDomain  []string       `json:"bypassDomain"`
}

type State struct {
	TunIp string `json:"tunIp"`
	AndroidVpnRawOptions
	CurrentProfileName string `json:"currentProfileName"`
}

type AndroidVpnOptions struct {
	Enable           bool           `json:"enable"`
	Port             int            `json:"port"`
	AccessControl    *AccessControl `json:"accessControl"`
	AllowBypass      bool           `json:"allowBypass"`
	SystemProxy      bool           `json:"systemProxy"`
	BypassDomain     []string       `json:"bypassDomain"`
	RouteAddress     []string       `json:"routeAddress"`
	Ipv4Address      string         `json:"ipv4Address"`
	Ipv6Address      string         `json:"ipv6Address"`
	DnsServerAddress string         `json:"dnsServerAddress"`
}

var CurrentState = &State{}

func GetIpv6Address() string {
	if CurrentState.Ipv6 {
		return DefaultIpv6Address
	}
	return ""
}

func GetDnsServerAddress() string {
	return DefaultDnsAddress
}
