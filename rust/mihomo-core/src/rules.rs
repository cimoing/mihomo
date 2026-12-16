#[derive(Debug, Clone)]
pub enum Rule {
    Domain { payload: String, target: String },
    DomainSuffix { payload: String, target: String },
    DomainKeyword { payload: String, target: String },
    IpCidr { network: IpNet, target: String },
    Match { target: String },
}

#[derive(Debug, Clone)]
pub struct IpNet {
    addr: std::net::IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn parse(value: &str) -> Result<Self, String> {
        let (addr, prefix) = value
            .split_once('/')
            .ok_or_else(|| format!("cidr missing prefix: {value}"))?;
        let addr: std::net::IpAddr = addr
            .parse()
            .map_err(|_| format!("bad cidr address: {value}"))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| format!("bad cidr prefix: {value}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!("cidr prefix out of range: {value}"));
        }
        Ok(Self { addr, prefix })
    }

    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        match (self.addr, ip) {
            (std::net::IpAddr::V4(net), std::net::IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (std::net::IpAddr::V6(net), std::net::IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl Rule {
    pub fn parse(line: &str) -> Result<Self, String> {
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        if parts.is_empty() || parts[0].is_empty() {
            return Err("empty rule".into());
        }
        let kind = parts[0].to_ascii_uppercase();
        if kind == "MATCH" {
            let target = parts
                .get(1)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| "MATCH missing target".to_string())?;
            return Ok(Self::Match {
                target: (*target).to_string(),
            });
        }
        if parts.len() < 3 {
            return Err(format!("rule missing payload or target: {line}"));
        }
        let payload = parts[1].to_string();
        let target = parts[2].to_string();
        match kind.as_str() {
            "DOMAIN" => Ok(Self::Domain { payload, target }),
            "DOMAIN-SUFFIX" => Ok(Self::DomainSuffix { payload, target }),
            "DOMAIN-KEYWORD" => Ok(Self::DomainKeyword { payload, target }),
            "IP-CIDR" | "IP-CIDR6" => Ok(Self::IpCidr {
                network: IpNet::parse(&payload)?,
                target,
            }),
            other => Err(format!("unsupported rule type: {other}")),
        }
    }

    pub fn target(&self) -> &str {
        match self {
            Self::Domain { target, .. }
            | Self::DomainSuffix { target, .. }
            | Self::DomainKeyword { target, .. }
            | Self::IpCidr { target, .. }
            | Self::Match { target } => target,
        }
    }

    pub fn matches(&self, host: &str, ip: Option<std::net::IpAddr>) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        match self {
            Self::Domain { payload, .. } => host == payload.to_ascii_lowercase(),
            Self::DomainSuffix { payload, .. } => {
                let suffix = payload.trim_start_matches('.').to_ascii_lowercase();
                host == suffix || host.ends_with(&format!(".{suffix}"))
            }
            Self::DomainKeyword { payload, .. } => host.contains(&payload.to_ascii_lowercase()),
            Self::IpCidr { network, .. } => ip
                .or_else(|| host.parse().ok())
                .map(|ip| network.contains(ip))
                .unwrap_or(false),
            Self::Match { .. } => true,
        }
    }
}

pub fn lookup<'a>(rules: &'a [Rule], host: &str, ip: Option<std::net::IpAddr>) -> &'a str {
    for rule in rules {
        if rule.matches(host, ip) {
            return rule.target();
        }
    }
    "DIRECT"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_domain_and_cidr() {
        let rules = vec![
            Rule::parse("DOMAIN,api.example.com,DIRECT").unwrap(),
            Rule::parse("DOMAIN-SUFFIX,example.com,PROXY").unwrap(),
            Rule::parse("DOMAIN-KEYWORD,google,PROXY").unwrap(),
            Rule::parse("IP-CIDR,10.0.0.0/8,DIRECT").unwrap(),
            Rule::parse("MATCH,REJECT").unwrap(),
        ];
        assert_eq!(lookup(&rules, "api.example.com", None), "DIRECT");
        assert_eq!(lookup(&rules, "www.example.com", None), "PROXY");
        assert_eq!(lookup(&rules, "accounts.google.com", None), "PROXY");
        assert_eq!(
            lookup(&rules, "10.1.2.3", Some("10.1.2.3".parse().unwrap())),
            "DIRECT"
        );
        assert_eq!(lookup(&rules, "other.test", None), "REJECT");
    }
}
