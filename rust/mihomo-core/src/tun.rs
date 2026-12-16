use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::config::Proxy;
use crate::dial;
use crate::dns::{build_a_response, build_empty_response, query_name};
use crate::engine::Engine;

const TCP_LIMIT: usize = 128;
const UDP_IDLE: Duration = Duration::from_secs(60);

pub struct TunHandle {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TunHandle {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub fn start(engine: Arc<Engine>, fd: RawFd, mtu: i32) -> Result<TunHandle, String> {
    let dup = unsafe { libc::dup(fd) };
    if dup < 0 {
        return Err("dup tun fd failed".into());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(dup) };
    set_nonblocking(owned.as_raw_fd())?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();
    let mtu = if mtu > 0 { mtu as usize } else { 1500 };
    let thread = std::thread::Builder::new()
        .name("mihomo-tun".into())
        .spawn(move || {
            if let Err(err) = run_stack(engine, owned, mtu, stop_flag) {
                eprintln!("tun stack stopped: {err}");
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(TunHandle {
        stop,
        thread: Some(thread),
    })
}

fn set_nonblocking(fd: RawFd) -> Result<(), String> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err("fcntl get failed".into());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err("fcntl nonblock failed".into());
    }
    Ok(())
}

fn run_stack(
    engine: Arc<Engine>,
    fd: OwnedFd,
    mtu: usize,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    let runtime = engine.runtime_handle()?;
    let mut device = TunDevice {
        fd: fd.as_raw_fd(),
        mtu,
        rx: VecDeque::new(),
        pending_tcp: Vec::new(),
        pending_udp: Vec::new(),
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = 7;
    let mut iface = Interface::new(config, &mut device, Instant::from_millis(0));
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 16))
            .ok();
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 1))
        .map_err(|_| "add default route failed".to_string())?;
    iface.set_any_ip(true);

    let mut sockets = SocketSet::new(Vec::new());
    let (udp_tx, mut udp_rx) = mpsc::unbounded_channel::<UdpReply>();
    let started = StdInstant::now();
    let mut listeners: HashMap<(Ipv4Addr, u16), SocketHandle> = HashMap::new();
    let mut bridges: Vec<TcpBridge> = Vec::new();
    let mut udp_flows: HashMap<UdpKey, UdpFlow> = HashMap::new();

    while !stop.load(Ordering::SeqCst) {
        device.poll_read(&engine);
        let pending_tcp = std::mem::take(&mut device.pending_tcp);
        for (dst, port) in pending_tcp {
            ensure_listener(&mut sockets, &mut listeners, dst, port);
        }
        let pending_udp = std::mem::take(&mut device.pending_udp);
        for packet in pending_udp {
            handle_udp_packet(&engine, &runtime, &udp_tx, &mut udp_flows, packet);
        }

        let now = Instant::from_millis(started.elapsed().as_millis() as i64);
        iface.poll(now, &mut device, &mut sockets);
        promote_listeners(
            &engine,
            &runtime,
            &mut sockets,
            &mut listeners,
            &mut bridges,
        );
        pump_bridges(&mut sockets, &mut bridges);
        while let Ok(reply) = udp_rx.try_recv() {
            let packet = udp_packet(reply.src, reply.dst, &reply.payload);
            write_packet(device.fd, &packet);
        }
        udp_flows.retain(|_, flow| flow.last.elapsed() < UDP_IDLE);
        std::thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}

fn ensure_listener(
    sockets: &mut SocketSet<'_>,
    listeners: &mut HashMap<(Ipv4Addr, u16), SocketHandle>,
    dst: Ipv4Addr,
    port: u16,
) {
    if port == 0 || listeners.contains_key(&(dst, port)) || listeners.len() >= TCP_LIMIT {
        return;
    }
    let rx = tcp::SocketBuffer::new(vec![0; 32 * 1024]);
    let tx = tcp::SocketBuffer::new(vec![0; 32 * 1024]);
    let mut socket = tcp::Socket::new(rx, tx);
    let endpoint = IpListenEndpoint {
        addr: Some(IpAddress::Ipv4(Ipv4Address::from(dst))),
        port,
    };
    if socket.listen(endpoint).is_err() {
        return;
    }
    let handle = sockets.add(socket);
    listeners.insert((dst, port), handle);
}

fn promote_listeners(
    engine: &Arc<Engine>,
    runtime: &tokio::runtime::Handle,
    sockets: &mut SocketSet<'_>,
    listeners: &mut HashMap<(Ipv4Addr, u16), SocketHandle>,
    bridges: &mut Vec<TcpBridge>,
) {
    let keys: Vec<(Ipv4Addr, u16)> = listeners.keys().copied().collect();
    for key in keys {
        let Some(handle) = listeners.get(&key).copied() else {
            continue;
        };
        let socket = sockets.get::<tcp::Socket>(handle);
        if socket.is_listening() || !socket.is_active() {
            continue;
        }
        listeners.remove(&key);
        if bridges.len() >= TCP_LIMIT {
            sockets.get_mut::<tcp::Socket>(handle).abort();
            sockets.remove(handle);
            continue;
        }
        let (to_remote_tx, to_remote_rx) = mpsc::channel::<Vec<u8>>(32);
        let (from_remote_tx, from_remote_rx) = mpsc::channel::<Vec<u8>>(32);
        let engine = engine.clone();
        let host = engine.resolve_host(&key.0.to_string());
        let port = key.1;
        runtime.spawn(async move {
            relay_tcp(engine, host, port, to_remote_rx, from_remote_tx).await;
        });
        bridges.push(TcpBridge {
            handle,
            key,
            to_remote: to_remote_tx,
            from_remote: from_remote_rx,
            pending_write: VecDeque::new(),
            remote_closed: false,
        });
        ensure_listener(sockets, listeners, key.0, key.1);
    }
}

async fn relay_tcp(
    engine: Arc<Engine>,
    host: String,
    port: u16,
    mut from_tun: mpsc::Receiver<Vec<u8>>,
    to_tun: mpsc::Sender<Vec<u8>>,
) {
    let Ok(mut remote) = engine.dial_tcp(&host, port).await else {
        return;
    };
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            chunk = from_tun.recv() => {
                match chunk {
                    Some(data) => {
                        if remote.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        let _ = remote.shutdown().await;
                        break;
                    }
                }
            }
            read = remote.read(&mut buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if to_tun.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn pump_bridges(sockets: &mut SocketSet<'_>, bridges: &mut Vec<TcpBridge>) {
    bridges.retain_mut(|bridge| {
        let socket = sockets.get_mut::<tcp::Socket>(bridge.handle);
        let mut buf = [0u8; 16 * 1024];
        while socket.can_recv() {
            match socket.recv_slice(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if bridge.to_remote.try_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        loop {
            if bridge.pending_write.is_empty() {
                match bridge.from_remote.try_recv() {
                    Ok(data) => bridge.pending_write.push_back(data),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        bridge.remote_closed = true;
                        break;
                    }
                }
            }
            let Some(front) = bridge.pending_write.front_mut() else {
                break;
            };
            if !socket.can_send() {
                break;
            }
            match socket.send_slice(front) {
                Ok(0) => break,
                Ok(n) if n >= front.len() => {
                    bridge.pending_write.pop_front();
                }
                Ok(n) => {
                    front.drain(..n);
                    break;
                }
                Err(_) => break,
            }
        }
        if bridge.remote_closed && bridge.pending_write.is_empty() && socket.may_send() {
            socket.close();
        }
        if !socket.is_open() {
            sockets.remove(bridge.handle);
            return false;
        }
        true
    });
}

struct TcpBridge {
    handle: SocketHandle,
    key: (Ipv4Addr, u16),
    to_remote: mpsc::Sender<Vec<u8>>,
    from_remote: mpsc::Receiver<Vec<u8>>,
    pending_write: VecDeque<Vec<u8>>,
    remote_closed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct UdpKey {
    src: SocketAddrV4,
    dst: SocketAddrV4,
}

struct UdpFlow {
    tx: mpsc::Sender<Vec<u8>>,
    last: StdInstant,
}

struct UdpDatagram {
    src: SocketAddrV4,
    dst: SocketAddrV4,
    payload: Vec<u8>,
}

struct UdpReply {
    src: SocketAddrV4,
    dst: SocketAddrV4,
    payload: Vec<u8>,
}

fn handle_udp_packet(
    engine: &Arc<Engine>,
    runtime: &tokio::runtime::Handle,
    replies: &mpsc::UnboundedSender<UdpReply>,
    flows: &mut HashMap<UdpKey, UdpFlow>,
    packet: UdpDatagram,
) {
    let key = UdpKey {
        src: packet.src,
        dst: packet.dst,
    };
    if let Some(flow) = flows.get_mut(&key) {
        flow.last = StdInstant::now();
        let _ = flow.tx.try_send(packet.payload);
        return;
    }
    if flows.len() >= 256 {
        return;
    }
    let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
    let _ = tx.try_send(packet.payload);
    flows.insert(
        key,
        UdpFlow {
            tx,
            last: StdInstant::now(),
        },
    );
    let engine = engine.clone();
    let replies = replies.clone();
    runtime.spawn(async move {
        relay_udp(engine, packet.src, packet.dst, rx, replies).await;
    });
}

async fn relay_udp(
    engine: Arc<Engine>,
    client: SocketAddrV4,
    remote: SocketAddrV4,
    inbound: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::UnboundedSender<UdpReply>,
) {
    let host = engine.resolve_host(&remote.ip().to_string());
    let port = remote.port();
    let Ok((host, proxy)) = engine.route_proxy(&host, port).await else {
        return;
    };
    match proxy {
        Proxy::Direct => relay_udp_direct(engine, host, port, client, remote, inbound, replies).await,
        Proxy::Hysteria2(cfg) => {
            relay_udp_hy2(engine, cfg, host, port, client, remote, inbound, replies).await
        }
        Proxy::Reject | Proxy::Vmess(_) => {}
    }
}

async fn relay_udp_direct(
    engine: Arc<Engine>,
    host: String,
    port: u16,
    client: SocketAddrV4,
    remote: SocketAddrV4,
    mut inbound: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::UnboundedSender<UdpReply>,
) {
    let Ok(addr) = dial::resolve_ipv4(&host, port).await else {
        return;
    };
    let Ok(socket) = dial::bind_udp(&engine.protect()).await else {
        return;
    };
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        tokio::select! {
            payload = inbound.recv() => {
                let Some(payload) = payload else { break };
                if socket.send_to(&payload, addr).await.is_err() {
                    break;
                }
            }
            received = socket.recv_from(&mut buf) => {
                let Ok((n, _)) = received else { break };
                let _ = replies.send(UdpReply {
                    src: remote,
                    dst: client,
                    payload: buf[..n].to_vec(),
                });
            }
            _ = tokio::time::sleep(UDP_IDLE) => break,
        }
    }
}

async fn relay_udp_hy2(
    engine: Arc<Engine>,
    cfg: crate::config::Hy2Config,
    host: String,
    port: u16,
    client: SocketAddrV4,
    remote: SocketAddrV4,
    mut inbound: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::UnboundedSender<UdpReply>,
) {
    let client_hy2 = engine.hy2_client(&cfg);
    let Ok(session) = client_hy2.dial_udp().await else {
        return;
    };
    loop {
        tokio::select! {
            payload = inbound.recv() => {
                let Some(payload) = payload else { break };
                if session.send(&host, port, &payload).is_err() {
                    break;
                }
            }
            received = session.recv() => {
                let Ok((_, _, payload)) = received else { break };
                let _ = replies.send(UdpReply {
                    src: remote,
                    dst: client,
                    payload,
                });
            }
            _ = tokio::time::sleep(UDP_IDLE) => break,
        }
    }
}

struct TunDevice {
    fd: RawFd,
    mtu: usize,
    rx: VecDeque<Vec<u8>>,
    pending_tcp: Vec<(Ipv4Addr, u16)>,
    pending_udp: Vec<UdpDatagram>,
}

impl TunDevice {
    fn poll_read(&mut self, engine: &Engine) {
        let mut buf = vec![0u8; self.mtu + 64];
        loop {
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut _, buf.len()) };
            if n <= 0 {
                break;
            }
            let packet = buf[..n as usize].to_vec();
            if self.consume_local(engine, &packet) {
                continue;
            }
            if let Some((dst, port, syn)) = tcp_syn(&packet) {
                if syn {
                    self.pending_tcp.push((dst, port));
                }
                self.rx.push_back(packet);
            }
        }
    }

    fn consume_local(&mut self, engine: &Engine, packet: &[u8]) -> bool {
        let Some(udp) = parse_udp(packet) else {
            return false;
        };
        if udp.dst.port() == 53 && engine.fake_ip_enabled() {
            if let Some((name, qtype)) = query_name(&udp.payload) {
                let response = if qtype == 1 {
                    build_a_response(&udp.payload, engine.fake_ip(&name))
                } else {
                    build_empty_response(&udp.payload)
                };
                if let Some(response) = response {
                    let reply = udp_packet(udp.dst, udp.src, &response);
                    write_packet(self.fd, &reply);
                }
            }
            return true;
        }
        self.pending_udp.push(udp);
        true
    }
}

struct TunRx(Vec<u8>);
struct TunTx {
    fd: RawFd,
}

impl RxToken for TunRx {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

impl TxToken for TunTx {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        write_packet(self.fd, &buf);
        result
    }
}

impl Device for TunDevice {
    type RxToken<'a> = TunRx;
    type TxToken<'a> = TunTx;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((TunRx(packet), TunTx { fd: self.fd }))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TunTx { fd: self.fd })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

fn tcp_syn(packet: &[u8]) -> Option<(Ipv4Addr, u16, bool)> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if packet.len() < ihl + 20 || packet[9] != 6 {
        return None;
    }
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    let flags = packet[ihl + 13];
    let syn = flags & 0x02 != 0 && flags & 0x10 == 0;
    Some((dst, port, syn))
}

fn parse_udp(packet: &[u8]) -> Option<UdpDatagram> {
    if packet.len() < 28 || packet[0] >> 4 != 4 || packet[9] != 17 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if packet.len() < ihl + 8 {
        return None;
    }
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    let udp_len = u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]) as usize;
    if udp_len < 8 || ihl + udp_len > packet.len() {
        return None;
    }
    Some(UdpDatagram {
        src: SocketAddrV4::new(src_ip, src_port),
        dst: SocketAddrV4::new(dst_ip, dst_port),
        payload: packet[ihl + 8..ihl + udp_len].to_vec(),
    })
}

fn udp_packet(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total = 20 + udp_len;
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&src.ip().octets());
    packet[16..20].copy_from_slice(&dst.ip().octets());
    let ip_sum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    packet[20..22].copy_from_slice(&src.port().to_be_bytes());
    packet[22..24].copy_from_slice(&dst.port().to_be_bytes());
    packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[28..].copy_from_slice(payload);
    let udp_sum = udp_checksum(src, dst, &packet[20..]);
    packet[26..28].copy_from_slice(&udp_sum.to_be_bytes());
    packet
}

fn udp_checksum(src: SocketAddrV4, dst: SocketAddrV4, udp: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + udp.len());
    pseudo.extend_from_slice(&src.ip().octets());
    pseudo.extend_from_slice(&dst.ip().octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(udp);
    let sum = checksum(&pseudo);
    if sum == 0 {
        0xffff
    } else {
        sum
    }
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(byte) = chunks.remainder().first() {
        sum += u32::from(*byte) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn write_packet(fd: RawFd, packet: &[u8]) {
    unsafe {
        libc::write(fd, packet.as_ptr() as *const _, packet.len());
    }
}

#[allow(dead_code)]
fn _sockaddr(addr: SocketAddrV4) -> SocketAddr {
    SocketAddr::V4(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tcp_syn_destination() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[9] = 6;
        packet[16..20].copy_from_slice(&[1, 2, 3, 4]);
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[33] = 0x02;
        let (dst, port, syn) = tcp_syn(&packet).unwrap();
        assert_eq!(dst, Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(port, 443);
        assert!(syn);
    }

    #[test]
    fn udp_packet_roundtrip() {
        let src = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), 53);
        let dst = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 53000);
        let packet = udp_packet(src, dst, b"dns");
        let parsed = parse_udp(&packet).unwrap();
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.payload, b"dns");
    }
}
