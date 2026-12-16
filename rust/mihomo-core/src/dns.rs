use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use parking_lot::Mutex;

#[derive(Clone)]
pub struct FakeIpPool {
    inner: Arc<Mutex<PoolInner>>,
}

struct PoolInner {
    base: u32,
    next: u32,
    end: u32,
    host_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_host: HashMap<Ipv4Addr, String>,
}

impl FakeIpPool {
    pub fn new(cidr: &str) -> Result<Self, String> {
        let (addr, prefix) = cidr
            .split_once('/')
            .ok_or_else(|| format!("bad fake-ip range {cidr}"))?;
        let addr: Ipv4Addr = addr
            .parse()
            .map_err(|_| format!("bad fake-ip range {cidr}"))?;
        let prefix: u32 = prefix
            .parse()
            .map_err(|_| format!("bad fake-ip range {cidr}"))?;
        if prefix > 30 {
            return Err("fake-ip prefix must leave room for addresses".into());
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let base = u32::from(addr) & mask;
        let size = 1u32 << (32 - prefix);
        Ok(Self {
            inner: Arc::new(Mutex::new(PoolInner {
                base,
                next: base + 2,
                end: base + size - 1,
                host_to_ip: HashMap::new(),
                ip_to_host: HashMap::new(),
            })),
        })
    }

    pub fn allocate(&self, host: &str) -> Ipv4Addr {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut inner = self.inner.lock();
        if let Some(ip) = inner.host_to_ip.get(&host) {
            return *ip;
        }
        if inner.next >= inner.end {
            inner.next = inner.base + 2;
        }
        let ip = Ipv4Addr::from(inner.next);
        inner.next += 1;
        if let Some(old) = inner.ip_to_host.insert(ip, host.clone()) {
            inner.host_to_ip.remove(&old);
        }
        inner.host_to_ip.insert(host, ip);
        ip
    }

    pub fn lookup_host(&self, ip: Ipv4Addr) -> Option<String> {
        self.inner.lock().ip_to_host.get(&ip).cloned()
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let inner = self.inner.lock();
        let value = u32::from(ip);
        value > inner.base && value < inner.end
    }
}

pub fn build_empty_response(query: &[u8]) -> Option<Vec<u8>> {
    build_response(query, None)
}

pub fn build_a_response(query: &[u8], ip: Ipv4Addr) -> Option<Vec<u8>> {
    build_response(query, Some(ip))
}

fn build_response(query: &[u8], ip: Option<Ipv4Addr>) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut offset = 12;
    loop {
        if offset >= query.len() {
            return None;
        }
        let len = query[offset] as usize;
        offset += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || offset + len > query.len() {
            return None;
        }
        offset += len;
    }
    if offset + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[offset], query[offset + 1]]);
    let question_end = offset + 4;
    let mut out = Vec::with_capacity(question_end + 16);
    out.extend_from_slice(&query[..2]);
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    if qtype == 1 && ip.is_some() {
        out.extend_from_slice(&1u16.to_be_bytes());
    } else {
        out.extend_from_slice(&0u16.to_be_bytes());
    }
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..question_end]);
    if let (1, Some(ip)) = (qtype, ip) {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_is_stable_for_host() {
        let pool = FakeIpPool::new("198.18.0.1/16").unwrap();
        let first = pool.allocate("Example.COM");
        let second = pool.allocate("example.com");
        assert_eq!(first, second);
        assert_eq!(pool.lookup_host(first).as_deref(), Some("example.com"));
        assert!(pool.contains(first));
    }

    #[test]
    fn dns_a_response_contains_fake_ip() {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[7]);
        query.extend_from_slice(b"example");
        query.extend_from_slice(&[3]);
        query.extend_from_slice(b"com");
        query.push(0);
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        let (name, qtype) = query_name(&query).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(qtype, 1);
        let response = build_a_response(&query, Ipv4Addr::new(198, 18, 0, 2)).unwrap();
        assert_eq!(&response[response.len() - 4..], &[198, 18, 0, 2]);
    }
}

pub fn query_name(query: &[u8]) -> Option<(String, u16)> {
    if query.len() < 12 {
        return None;
    }
    let mut offset = 12usize;
    let mut labels = Vec::new();
    loop {
        if offset >= query.len() {
            return None;
        }
        let len = query[offset] as usize;
        offset += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || offset + len > query.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&query[offset..offset + len]).into_owned());
        offset += len;
    }
    if offset + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[offset], query[offset + 1]]);
    Some((labels.join("."), qtype))
}
