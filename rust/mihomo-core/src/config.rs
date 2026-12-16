use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("yaml parse error: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("{0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Rule,
    Global,
    Direct,
}

impl Mode {
    pub fn parse(value: &str) -> Result<Self, ConfigError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "rule" => Ok(Self::Rule),
            "global" => Ok(Self::Global),
            "direct" => Ok(Self::Direct),
            other => Err(ConfigError::Invalid(format!("unsupported mode: {other}"))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub mixed_port: u16,
    pub mode: Mode,
    pub log_level: String,
    pub dns: DnsConfig,
    pub proxies: HashMap<String, Proxy>,
    pub groups: HashMap<String, SelectGroup>,
    pub rules: Vec<crate::rules::Rule>,
}

#[derive(Debug, Clone)]
pub struct DnsConfig {
    pub enable: bool,
    pub fake_ip: bool,
    pub fake_ip_range: String,
}

#[derive(Debug, Clone)]
pub struct SelectGroup {
    pub name: String,
    pub proxies: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum Proxy {
    Direct,
    Reject,
    Vmess(VmessConfig),
    Hysteria2(Hy2Config),
}

#[derive(Debug, Clone)]
pub struct VmessConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub cipher: String,
    pub tls: bool,
    pub skip_cert_verify: bool,
    pub servername: String,
    pub network: String,
    pub ws_path: String,
    pub ws_host: String,
}

#[derive(Debug, Clone)]
pub struct Hy2Config {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub ports: Vec<u16>,
    pub hop_interval_secs: u64,
    pub password: String,
    pub sni: String,
    pub skip_cert_verify: bool,
    pub obfs: String,
    pub obfs_password: String,
    pub up_mbps: u64,
    pub down_mbps: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RawConfig {
    #[serde(default)]
    mixed_port: u16,
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default = "default_log")]
    log_level: String,
    #[serde(default)]
    dns: RawDns,
    #[serde(default)]
    proxies: Vec<serde_yaml::Value>,
    #[serde(default)]
    proxy_groups: Vec<RawGroup>,
    #[serde(default)]
    rules: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RawDns {
    #[serde(default)]
    enable: bool,
    #[serde(default)]
    enhanced_mode: String,
    #[serde(default = "default_fake_ip")]
    fake_ip_range: String,
}

#[derive(Debug, Deserialize)]
struct RawGroup {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    proxies: Vec<String>,
}

fn default_mode() -> String {
    "rule".into()
}
fn default_log() -> String {
    "info".into()
}
fn default_fake_ip() -> String {
    "198.18.0.1/16".into()
}

pub fn parse(yaml: &str) -> Result<Config, ConfigError> {
    let raw: RawConfig = serde_yaml::from_str(yaml)?;
    let mode = Mode::parse(&raw.mode)?;
    let mut proxies = HashMap::new();
    proxies.insert("DIRECT".into(), Proxy::Direct);
    proxies.insert("REJECT".into(), Proxy::Reject);
    for item in raw.proxies {
        let proxy = parse_proxy(item)?;
        let name = proxy_name(&proxy).to_string();
        if proxies.contains_key(&name) {
            return Err(ConfigError::Invalid(format!("duplicate proxy: {name}")));
        }
        proxies.insert(name, proxy);
    }
    let mut groups = HashMap::new();
    for group in raw.proxy_groups {
        if group.kind != "select" {
            return Err(ConfigError::Invalid(format!(
                "proxy group {} uses unsupported type {}",
                group.name, group.kind
            )));
        }
        if group.proxies.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "proxy group {} has no proxies",
                group.name
            )));
        }
        groups.insert(
            group.name.clone(),
            SelectGroup {
                name: group.name,
                proxies: group.proxies,
            },
        );
    }
    let mut rules = Vec::new();
    for line in raw.rules {
        rules.push(crate::rules::Rule::parse(&line).map_err(ConfigError::Invalid)?);
    }
    if rules.is_empty() {
        rules.push(crate::rules::Rule::parse("MATCH,DIRECT").unwrap());
    }
    Ok(Config {
        mixed_port: raw.mixed_port,
        mode,
        log_level: raw.log_level,
        dns: DnsConfig {
            enable: raw.dns.enable || raw.dns.enhanced_mode == "fake-ip",
            fake_ip: raw.dns.enhanced_mode.is_empty() || raw.dns.enhanced_mode == "fake-ip",
            fake_ip_range: if raw.dns.fake_ip_range.is_empty() {
                default_fake_ip()
            } else {
                raw.dns.fake_ip_range
            },
        },
        proxies,
        groups,
        rules,
    })
}

fn proxy_name(proxy: &Proxy) -> &str {
    match proxy {
        Proxy::Direct => "DIRECT",
        Proxy::Reject => "REJECT",
        Proxy::Vmess(cfg) => &cfg.name,
        Proxy::Hysteria2(cfg) => &cfg.name,
    }
}

fn parse_proxy(value: serde_yaml::Value) -> Result<Proxy, ConfigError> {
    let kind = value
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ConfigError::Invalid("proxy missing type".into()))?
        .to_string();
    match kind.as_str() {
        "direct" => Ok(Proxy::Direct),
        "vmess" => Ok(Proxy::Vmess(parse_vmess(value)?)),
        "hysteria2" => Ok(Proxy::Hysteria2(parse_hy2(value)?)),
        other => Err(ConfigError::Invalid(format!(
            "unsupported proxy type: {other}"
        ))),
    }
}

fn parse_vmess(value: serde_yaml::Value) -> Result<VmessConfig, ConfigError> {
    let name = required_str(&value, "name")?;
    let server = required_str(&value, "server")?;
    let port = required_port(&value)?;
    let uuid = required_str(&value, "uuid")?;
    let cipher = optional_str(&value, "cipher").unwrap_or_else(|| "auto".into());
    let network = optional_str(&value, "network").unwrap_or_else(|| "tcp".into());
    if !matches!(network.as_str(), "tcp" | "ws") {
        return Err(ConfigError::Invalid(format!(
            "vmess {name} network {network} is not supported yet"
        )));
    }
    let ws = value.get("ws-opts");
    let ws_path = ws
        .and_then(|v| v.get("path"))
        .and_then(|v| v.as_str())
        .unwrap_or("/")
        .to_string();
    let ws_host = ws
        .and_then(|v| v.get("headers"))
        .and_then(|v| v.get("Host").or_else(|| v.get("host")))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let servername = optional_str(&value, "servername")
        .or_else(|| optional_str(&value, "sni"))
        .unwrap_or_else(|| server.clone());
    Ok(VmessConfig {
        name,
        server,
        port,
        uuid,
        cipher,
        tls: value.get("tls").and_then(|v| v.as_bool()).unwrap_or(false),
        skip_cert_verify: value
            .get("skip-cert-verify")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        servername,
        network,
        ws_path,
        ws_host,
    })
}

fn parse_hy2(value: serde_yaml::Value) -> Result<Hy2Config, ConfigError> {
    let name = required_str(&value, "name")?;
    let server = required_str(&value, "server")?;
    let port = value
        .get("port")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u16;
    let ports = parse_ports(optional_str(&value, "ports").as_deref(), port)?;
    if ports.is_empty() {
        return Err(ConfigError::Invalid(format!("hysteria2 {name} missing port")));
    }
    let hop = optional_str(&value, "hop-interval")
        .and_then(|v| v.trim_end_matches('s').parse::<u64>().ok())
        .unwrap_or(30);
    Ok(Hy2Config {
        name,
        server: server.clone(),
        port: ports[0],
        ports,
        hop_interval_secs: hop.max(5),
        password: optional_str(&value, "password").unwrap_or_default(),
        sni: optional_str(&value, "sni").unwrap_or(server),
        skip_cert_verify: value
            .get("skip-cert-verify")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        obfs: optional_str(&value, "obfs").unwrap_or_default(),
        obfs_password: optional_str(&value, "obfs-password").unwrap_or_default(),
        up_mbps: parse_bandwidth(optional_str(&value, "up").as_deref()),
        down_mbps: parse_bandwidth(optional_str(&value, "down").as_deref()),
    })
}

fn parse_ports(spec: Option<&str>, port: u16) -> Result<Vec<u16>, ConfigError> {
    let mut ports = Vec::new();
    if port != 0 {
        ports.push(port);
    }
    let Some(spec) = spec else {
        return Ok(ports);
    };
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start, end)) = part.split_once('-') {
            let start: u16 = start
                .trim()
                .parse()
                .map_err(|_| ConfigError::Invalid(format!("bad port range {part}")))?;
            let end: u16 = end
                .trim()
                .parse()
                .map_err(|_| ConfigError::Invalid(format!("bad port range {part}")))?;
            if start == 0 || end < start {
                return Err(ConfigError::Invalid(format!("bad port range {part}")));
            }
            for item in start..=end {
                if !ports.contains(&item) {
                    ports.push(item);
                }
            }
        } else {
            let item: u16 = part
                .parse()
                .map_err(|_| ConfigError::Invalid(format!("bad port {part}")))?;
            if !ports.contains(&item) {
                ports.push(item);
            }
        }
    }
    Ok(ports)
}

fn parse_bandwidth(value: Option<&str>) -> u64 {
    let Some(value) = value else {
        return 0;
    };
    let digits: String = value.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().unwrap_or(0)
}

fn required_str(value: &serde_yaml::Value, key: &str) -> Result<String, ConfigError> {
    value
        .get(key)
        .and_then(|v| v.as_str())
        .map(|v| v.to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ConfigError::Invalid(format!("missing {key}")))
}

fn optional_str(value: &serde_yaml::Value, key: &str) -> Option<String> {
    value.get(key).and_then(|v| {
        v.as_str()
            .map(|s| s.to_string())
            .or_else(|| v.as_u64().map(|n| n.to_string()))
    })
}

fn required_port(value: &serde_yaml::Value) -> Result<u16, ConfigError> {
    let port = value
        .get("port")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| ConfigError::Invalid("missing port".into()))?;
    u16::try_from(port).map_err(|_| ConfigError::Invalid("port out of range".into()))
}

pub fn split_host_port(value: &str) -> Result<(String, u16), ConfigError> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return Ok((addr.ip().to_string(), addr.port()));
    }
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| ConfigError::Invalid(format!("missing port in {value}")))?;
    let port = port
        .parse()
        .map_err(|_| ConfigError::Invalid(format!("bad port in {value}")))?;
    Ok((host.trim_matches(|c| c == '[' || c == ']').to_string(), port))
}

pub fn parse_ip(value: &str) -> Option<IpAddr> {
    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_subset() {
        let yaml = r#"
mixed-port: 7890
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
proxies:
  - name: vmess-node
    type: vmess
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: ws
    tls: true
    ws-opts:
      path: /ray
      headers:
        Host: example.com
  - name: hy2-node
    type: hysteria2
    server: example.com
    port: 443
    ports: 20000-20002
    password: secret
    obfs: salamander
    obfs-password: mask
proxy-groups:
  - name: PROXY
    type: select
    proxies: [hy2-node, vmess-node, DIRECT]
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - MATCH,DIRECT
"#;
        let config = parse(yaml).unwrap();
        assert_eq!(config.mixed_port, 7890);
        assert!(config.proxies.contains_key("vmess-node"));
        assert!(config.proxies.contains_key("hy2-node"));
        assert_eq!(config.groups["PROXY"].proxies[0], "hy2-node");
        assert_eq!(config.rules.len(), 2);
        match &config.proxies["hy2-node"] {
            Proxy::Hysteria2(cfg) => {
                assert!(cfg.ports.contains(&20001));
                assert_eq!(cfg.obfs, "salamander");
            }
            _ => panic!("expected hysteria2"),
        }
    }

    #[test]
    fn rejects_unknown_proxy_type() {
        let yaml = "proxies:\n  - name: ss\n    type: ss\n    server: example.com\n    port: 1\n";
        assert!(parse(yaml).is_err());
    }
}
