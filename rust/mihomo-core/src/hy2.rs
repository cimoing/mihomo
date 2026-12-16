use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use blake2::digest::{Update, VariableOutput};
use blake2::Blake2bVar;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, IdleTimeout, TransportConfig, UdpPoller,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::config::Hy2Config;
use crate::dial;
use crate::engine::ProtectFn;
use crate::vmess::BoxStream;

fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub fn client_tls_config(
    skip_verify: bool,
    alpn: Vec<Vec<u8>>,
) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let builder = rustls::ClientConfig::builder_with_provider(crypto_provider().into())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let mut config = if skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerify))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    config.alpn_protocols = alpn;
    Ok(config)
}

#[derive(Debug)]
struct SkipVerify;

impl rustls::client::danger::ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub struct Hy2Client {
    cfg: Hy2Config,
    protect: Option<ProtectFn>,
    session: Mutex<Option<Arc<Session>>>,
}

struct Session {
    _endpoint: Endpoint,
    conn: Connection,
    udp: bool,
    _h3: Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>>,
}

impl Hy2Client {
    pub fn new(cfg: Hy2Config, protect: Option<ProtectFn>) -> Self {
        Self {
            cfg,
            protect,
            session: Mutex::new(None),
        }
    }

    async fn session(&self) -> Result<Arc<Session>, String> {
        let mut guard = self.session.lock().await;
        if let Some(session) = guard.as_ref() {
            if session.conn.close_reason().is_none() {
                return Ok(session.clone());
            }
        }
        let session = Arc::new(connect_session(&self.cfg, &self.protect).await?);
        *guard = Some(session.clone());
        Ok(session)
    }

    pub async fn dial_tcp(&self, host: &str, port: u16) -> Result<BoxStream, String> {
        let session = self.session().await?;
        let (mut send, mut recv) = session.conn.open_bi().await.map_err(|e| e.to_string())?;
        let addr = format_addr(host, port);
        send.write_all(&encode_tcp_request(&addr))
            .await
            .map_err(|e| e.to_string())?;
        let (client, bridge) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let (mut local_read, mut local_write) = tokio::io::split(bridge);
            let uplink = async {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    let n = local_read.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    send.write_all(&buf[..n]).await?;
                }
                send.finish().ok();
                Ok::<(), std::io::Error>(())
            };
            let downlink = async {
                if let Err(err) = read_tcp_response(&mut recv).await {
                    return Err(std::io::Error::new(std::io::ErrorKind::Other, err));
                }
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match recv.read(&mut buf).await {
                        Ok(Some(n)) => local_write.write_all(&buf[..n]).await?,
                        Ok(None) => break,
                        Err(err) => {
                            return Err(std::io::Error::new(std::io::ErrorKind::Other, err));
                        }
                    }
                }
                local_write.shutdown().await
            };
            let _ = tokio::try_join!(uplink, downlink);
        });
        Ok(Box::new(client))
    }

    pub async fn dial_udp(&self) -> Result<Hy2Udp, String> {
        let session = self.session().await?;
        if !session.udp {
            return Err("hysteria2 server disabled udp".into());
        }
        Ok(Hy2Udp {
            conn: session.conn.clone(),
            session_id: rand::random(),
            packet_id: std::sync::atomic::AtomicU16::new(1),
        })
    }
}

pub struct Hy2Udp {
    conn: Connection,
    session_id: u32,
    packet_id: std::sync::atomic::AtomicU16,
}

impl Hy2Udp {
    pub fn send(&self, host: &str, port: u16, payload: &[u8]) -> Result<(), String> {
        let packet_id = self
            .packet_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let frame = encode_udp(self.session_id, packet_id, host, port, payload);
        self.conn
            .send_datagram(frame.into())
            .map_err(|e| e.to_string())
    }

    pub async fn recv(&self) -> Result<(String, u16, Vec<u8>), String> {
        loop {
            let datagram = self.conn.read_datagram().await.map_err(|e| e.to_string())?;
            if let Some(parsed) = decode_udp(&datagram) {
                if parsed.0 == self.session_id {
                    return Ok((parsed.1, parsed.2, parsed.3));
                }
            }
        }
    }
}

async fn connect_session(cfg: &Hy2Config, protect: &Option<ProtectFn>) -> Result<Session, String> {
    let canonical_port = if cfg.ports.len() > 1 {
        cfg.ports[0]
    } else {
        cfg.port
    };
    let addr = dial::resolve(&cfg.server, canonical_port)
        .await
        .map_err(|e| e.to_string())?;
    let socket = dial::bind_udp(protect).await.map_err(|e| e.to_string())?;
    let std_socket = socket.into_std().map_err(|e| e.to_string())?;
    let runtime = quinn::default_runtime().ok_or_else(|| "no quinn runtime".to_string())?;
    let mut udp_socket: Arc<dyn AsyncUdpSocket> = if cfg.obfs == "salamander" {
        if cfg.obfs_password.is_empty() {
            return Err("salamander requires obfs-password".into());
        }
        Arc::new(SalamanderSocket::new(
            std_socket,
            cfg.obfs_password.as_bytes(),
            addr,
        )?)
    } else {
        runtime
            .wrap_udp_socket(std_socket)
            .map_err(|e| e.to_string())?
    };
    if cfg.ports.len() > 1 {
        udp_socket = Arc::new(HopSocket::new(
            udp_socket,
            addr.ip(),
            cfg.ports.clone(),
            cfg.hop_interval_secs,
        ));
    }
    let mut endpoint = Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        udp_socket,
        runtime,
    )
    .map_err(|e| e.to_string())?;
    endpoint.set_default_client_config(client_config(cfg)?);
    let conn = endpoint
        .connect(addr, &cfg.sni)
        .map_err(|e| e.to_string())?
        .await
        .map_err(|e| e.to_string())?;
    let (udp, h3) = authenticate(&conn, cfg).await?;
    Ok(Session {
        _endpoint: endpoint,
        conn,
        udp,
        _h3: Mutex::new(h3),
    })
}

fn client_config(cfg: &Hy2Config) -> Result<ClientConfig, String> {
    let tls = client_tls_config(cfg.skip_cert_verify, vec![b"h3".to_vec()])?;
    let quic = QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?;
    let mut client = ClientConfig::new(Arc::new(quic));
    let mut transport = TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    transport.max_idle_timeout(Some(IdleTimeout::try_from(Duration::from_secs(30)).unwrap()));
    transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    client.transport_config(Arc::new(transport));
    Ok(client)
}

async fn authenticate(
    conn: &Connection,
    cfg: &Hy2Config,
) -> Result<(bool, h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>), String> {
    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, mut send_request) = h3::client::new(h3_conn)
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let request = http::Request::builder()
        .method("POST")
        .uri("https://hysteria/auth")
        .header("Hysteria-Auth", &cfg.password)
        .header("Hysteria-CC-RX", cfg.down_mbps.saturating_mul(125_000).to_string())
        .header("Hysteria-Padding", "mihomo")
        .body(())
        .map_err(|e| e.to_string())?;
    let mut stream = send_request
        .send_request(request)
        .await
        .map_err(|e| e.to_string())?;
    stream.finish().await.map_err(|e| e.to_string())?;
    let response = stream.recv_response().await.map_err(|e| e.to_string())?;
    if response.status().as_u16() != 233 {
        return Err(format!(
            "hysteria2 auth failed with status {}",
            response.status()
        ));
    }
    let udp = response
        .headers()
        .get("Hysteria-UDP")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(true);
    Ok((udp, send_request))
}

fn hop_port(ports: &[u16], interval_secs: u64, elapsed_secs: u64) -> u16 {
    let slot = (elapsed_secs / interval_secs.max(1)) as usize;
    ports[slot % ports.len()]
}

struct HopSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    peer_ip: IpAddr,
    ports: Vec<u16>,
    interval_secs: u64,
    started: Instant,
}

impl HopSocket {
    fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        peer_ip: IpAddr,
        ports: Vec<u16>,
        interval_secs: u64,
    ) -> Self {
        Self {
            inner,
            peer_ip,
            ports,
            interval_secs,
            started: Instant::now(),
        }
    }

    fn current_port(&self) -> u16 {
        hop_port(
            &self.ports,
            self.interval_secs,
            self.started.elapsed().as_secs(),
        )
    }

    fn rewrite_peer(&self, mut addr: SocketAddr) -> SocketAddr {
        if addr.ip() == self.peer_ip && self.ports.contains(&addr.port()) {
            addr.set_port(self.ports[0]);
        }
        addr
    }
}

impl std::fmt::Debug for HopSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HopSocket").finish()
    }
}

impl AsyncUdpSocket for HopSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        let mut hopped = transmit.clone();
        if hopped.destination.ip() == self.peer_ip {
            hopped.destination.set_port(self.current_port());
        }
        self.inner.try_send(&hopped)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(count)) => {
                for item in meta.iter_mut().take(count) {
                    item.addr = self.rewrite_peer(item.addr);
                }
                Poll::Ready(Ok(count))
            }
            other => other,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

fn format_addr(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn encode_tcp_request(addr: &str) -> Vec<u8> {
    let padding = b"mihomo";
    let mut out = Vec::new();
    put_varint(&mut out, 0x401);
    put_varint(&mut out, addr.len() as u64);
    out.extend_from_slice(addr.as_bytes());
    put_varint(&mut out, padding.len() as u64);
    out.extend_from_slice(padding);
    out
}

async fn read_tcp_response(recv: &mut quinn::RecvStream) -> Result<(), String> {
    let mut status = [0u8; 1];
    recv.read_exact(&mut status)
        .await
        .map_err(|e| e.to_string())?;
    let msg_len = read_varint_async(recv).await? as usize;
    if msg_len > 2048 {
        return Err("hysteria2 message too long".into());
    }
    let mut msg = vec![0u8; msg_len];
    recv.read_exact(&mut msg).await.map_err(|e| e.to_string())?;
    let pad_len = read_varint_async(recv).await? as usize;
    if pad_len > 4096 {
        return Err("hysteria2 padding too long".into());
    }
    let mut pad = vec![0u8; pad_len];
    recv.read_exact(&mut pad).await.map_err(|e| e.to_string())?;
    if status[0] != 0 {
        return Err(format!(
            "hysteria2 tcp rejected: {}",
            String::from_utf8_lossy(&msg)
        ));
    }
    Ok(())
}

fn put_varint(out: &mut Vec<u8>, value: u64) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16384 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 1_073_741_824 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

async fn read_varint_async(recv: &mut quinn::RecvStream) -> Result<u64, String> {
    let mut first = [0u8; 1];
    recv.read_exact(&mut first)
        .await
        .map_err(|e| e.to_string())?;
    let len = 1usize << (first[0] >> 6);
    let mut buf = vec![0u8; len];
    buf[0] = first[0] & 0x3f;
    if len > 1 {
        recv.read_exact(&mut buf[1..])
            .await
            .map_err(|e| e.to_string())?;
    }
    let mut value = 0u64;
    for byte in buf {
        value = (value << 8) | u64::from(byte);
    }
    Ok(value)
}

fn encode_udp(session: u32, packet_id: u16, host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let addr = format_addr(host, port);
    let mut out = Vec::new();
    out.extend_from_slice(&session.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(0);
    out.push(1);
    put_varint(&mut out, addr.len() as u64);
    out.extend_from_slice(addr.as_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_udp(data: &[u8]) -> Option<(u32, String, u16, Vec<u8>)> {
    if data.len() < 8 {
        return None;
    }
    let session = u32::from_be_bytes(data[0..4].try_into().ok()?);
    let mut offset = 8;
    let (addr_len, used) = read_varint(&data[offset..])?;
    offset += used;
    let addr_len = addr_len as usize;
    if offset + addr_len > data.len() {
        return None;
    }
    let addr = std::str::from_utf8(&data[offset..offset + addr_len]).ok()?;
    offset += addr_len;
    let (host, port) = crate::config::split_host_port(addr).ok()?;
    Some((session, host, port, data[offset..].to_vec()))
}

fn read_varint(data: &[u8]) -> Option<(u64, usize)> {
    if data.is_empty() {
        return None;
    }
    let len = 1usize << (data[0] >> 6);
    if data.len() < len {
        return None;
    }
    let mut value = u64::from(data[0] & 0x3f);
    for byte in &data[1..len] {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, len))
}

pub fn salamander_seal(password: &[u8], payload: &[u8], salt: &[u8; 8]) -> Vec<u8> {
    let mask = salamander_mask(password, salt);
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(salt);
    for (i, byte) in payload.iter().enumerate() {
        out.push(byte ^ mask[i % 32]);
    }
    out
}

pub fn salamander_open(password: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 8 {
        return None;
    }
    let salt: [u8; 8] = packet[..8].try_into().ok()?;
    let mask = salamander_mask(password, &salt);
    Some(
        packet[8..]
            .iter()
            .enumerate()
            .map(|(i, byte)| byte ^ mask[i % 32])
            .collect(),
    )
}

fn salamander_mask(password: &[u8], salt: &[u8; 8]) -> [u8; 32] {
    let mut hasher = Blake2bVar::new(32).expect("blake2b");
    hasher.update(password);
    hasher.update(salt);
    let mut out = [0u8; 32];
    hasher.finalize_variable(&mut out).expect("blake2b");
    out
}

struct SalamanderSocket {
    inner: tokio::io::unix::AsyncFd<std::net::UdpSocket>,
    password: Vec<u8>,
}

impl SalamanderSocket {
    fn new(
        socket: std::net::UdpSocket,
        password: &[u8],
        _remote: SocketAddr,
    ) -> Result<Self, String> {
        socket.set_nonblocking(true).map_err(|e| e.to_string())?;
        let inner = unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(
                socket,
                tokio::io::Interest::READABLE | tokio::io::Interest::WRITABLE,
            )
        }
        .map_err(|e| e.to_string())?;
        Ok(Self {
            inner,
            password: password.to_vec(),
        })
    }
}

impl std::fmt::Debug for SalamanderSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderSocket").finish()
    }
}

impl quinn::AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(SalamanderPoller { socket: self })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        let salt = rand::random::<[u8; 8]>();
        let sealed = salamander_seal(&self.password, transmit.contents, &salt);
        self.inner
            .get_ref()
            .send_to(&sealed, transmit.destination)
            .map(|_| ())
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        loop {
            let mut guard = match self.inner.poll_read_ready(cx) {
                std::task::Poll::Ready(Ok(guard)) => guard,
                std::task::Poll::Ready(Err(err)) => return std::task::Poll::Ready(Err(err)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            };
            let mut packet = [0u8; 2048];
            match guard.get_inner().recv_from(&mut packet) {
                Ok((n, addr)) => {
                    let Some(opened) = salamander_open(&self.password, &packet[..n]) else {
                        continue;
                    };
                    let len = opened.len().min(bufs[0].len());
                    bufs[0][..len].copy_from_slice(&opened[..len]);
                    meta[0] = quinn::udp::RecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return std::task::Poll::Ready(Ok(1));
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    guard.clear_ready();
                }
                Err(err) => return std::task::Poll::Ready(Err(err)),
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.get_ref().local_addr()
    }
}

#[derive(Debug)]
struct SalamanderPoller {
    socket: Arc<SalamanderSocket>,
}

impl quinn::UdpPoller for SalamanderPoller {
    fn poll_writable(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.socket.inner.poll_write_ready(cx) {
            std::task::Poll::Ready(Ok(_)) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salamander_roundtrip() {
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let sealed = salamander_seal(b"secret", b"quic-packet", &salt);
        assert_eq!(salamander_open(b"secret", &sealed).unwrap(), b"quic-packet");
    }

    #[test]
    fn hop_port_advances_by_interval() {
        let ports = [18450, 18451, 18452];
        assert_eq!(hop_port(&ports, 5, 0), 18450);
        assert_eq!(hop_port(&ports, 5, 4), 18450);
        assert_eq!(hop_port(&ports, 5, 5), 18451);
        assert_eq!(hop_port(&ports, 5, 10), 18452);
        assert_eq!(hop_port(&ports, 5, 15), 18450);
    }

    #[test]
    fn tcp_request_starts_with_frame_id() {
        let frame = encode_tcp_request("example.com:443");
        let (id, used) = read_varint(&frame).unwrap();
        assert_eq!(id, 0x401);
        let (len, used2) = read_varint(&frame[used..]).unwrap();
        assert_eq!(&frame[used + used2..used + used2 + len as usize], b"example.com:443");
    }
}
