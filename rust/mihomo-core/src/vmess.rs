use std::time::{SystemTime, UNIX_EPOCH};

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use chacha20poly1305::ChaCha20Poly1305;
use crc32fast::Hasher as Crc32;
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use rand::RngCore;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use uuid::Uuid;

use crate::config::VmessConfig;
use crate::dial;
use crate::engine::ProtectFn;

type HmacSha256 = Hmac<Sha256>;

const KDF_SALT: &[u8] = b"VMess AEAD KDF";
const CHUNK: usize = 16 * 1024;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;

pub async fn connect(
    cfg: &VmessConfig,
    host: &str,
    port: u16,
    protect: &Option<ProtectFn>,
) -> Result<DuplexStream, String> {
    let addr = dial::resolve(&cfg.server, cfg.port)
        .await
        .map_err(|e| e.to_string())?;
    let tcp = dial::connect_tcp(addr, protect)
        .await
        .map_err(|e| e.to_string())?;
    let mut upstream: BoxStream = Box::new(tcp);
    if cfg.tls {
        upstream = tls_connect(upstream, &cfg.servername, cfg.skip_cert_verify).await?;
    }
    if cfg.network == "ws" {
        let host_header = if cfg.ws_host.is_empty() {
            cfg.server.clone()
        } else {
            cfg.ws_host.clone()
        };
        upstream = ws_connect(upstream, &host_header, &cfg.ws_path).await?;
    }
    let security = security_byte(&cfg.cipher)?;
    handshake_and_pump(upstream, &cfg.uuid, security, host, port).await
}

async fn tls_connect(
    stream: BoxStream,
    servername: &str,
    skip_verify: bool,
) -> Result<BoxStream, String> {
    let config = crate::hy2::client_tls_config(skip_verify, vec![b"http/1.1".to_vec()])?;
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from(servername.to_string())
        .map_err(|e| e.to_string())?;
    let tls = connector
        .connect(name, stream)
        .await
        .map_err(|e| e.to_string())?;
    Ok(Box::new(tls))
}

async fn ws_connect(mut stream: BoxStream, host: &str, path: &str) -> Result<BoxStream, String> {
    let mut key = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key);
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        base64_encode(&key)
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while buf.len() < 8192 {
        stream
            .read_exact(&mut byte)
            .await
            .map_err(|e| e.to_string())?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    if !(text.starts_with("HTTP/1.1 101") || text.starts_with("HTTP/1.0 101")) {
        return Err(format!(
            "websocket handshake failed: {}",
            text.lines().next().unwrap_or("")
        ));
    }
    let (client, bridge) = tokio::io::duplex(32 * 1024);
    tokio::spawn(async move {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (mut local_read, mut local_write) = tokio::io::split(bridge);
        let uplink = async {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let n = local_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                writer.write_all(&encode_ws_frame(&buf[..n])).await?;
            }
            writer.shutdown().await
        };
        let downlink = async {
            loop {
                let payload = read_ws_frame(&mut reader).await?;
                if payload.is_empty() {
                    break;
                }
                local_write.write_all(&payload).await?;
            }
            local_write.shutdown().await
        };
        let _ = tokio::try_join!(uplink, downlink);
        Ok::<(), std::io::Error>(())
    });
    Ok(Box::new(client))
}

fn encode_ws_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x82);
    if payload.len() < 126 {
        frame.push(0x80 | payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    let mut mask = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut mask);
    frame.extend_from_slice(&mask);
    for (i, byte) in payload.iter().enumerate() {
        frame.push(byte ^ mask[i % 4]);
    }
    frame
}

async fn read_ws_frame<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut hdr = [0u8; 2];
    reader.read_exact(&mut hdr).await?;
    let opcode = hdr[0] & 0x0f;
    let masked = hdr[1] & 0x80 != 0;
    let mut len = (hdr[1] & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        reader.read_exact(&mut ext).await?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        reader.read_exact(&mut ext).await?;
        len = u64::from_be_bytes(ext) as usize;
    }
    let mut mask = [0u8; 4];
    if masked {
        reader.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    if masked {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
    }
    if opcode == 0x8 {
        return Ok(Vec::new());
    }
    if opcode == 0x9 {
        return Ok(Vec::new());
    }
    Ok(payload)
}

fn security_byte(cipher: &str) -> Result<u8, String> {
    match cipher {
        "auto" | "aes-128-gcm" => Ok(3),
        "chacha20-poly1305" => Ok(4),
        "none" | "zero" => Ok(5),
        other => Err(format!("unsupported vmess cipher {other}")),
    }
}

pub fn cmd_key(uuid: &str) -> Result<[u8; 16], String> {
    let id = Uuid::parse_str(uuid).map_err(|e| e.to_string())?;
    let mut hasher = Md5::new();
    hasher.update(id.as_bytes());
    hasher.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    let sum = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&sum);
    Ok(key)
}

fn nest_vmess(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut fns: Vec<Vec<u8>> = vec![KDF_SALT.to_vec()];
    for item in path {
        fns.push(item.to_vec());
    }
    fn eval(fns: &[Vec<u8>], data: &[u8]) -> [u8; 32] {
        if fns.len() == 1 {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(&fns[0]).expect("hmac");
            mac.update(data);
            return mac.finalize().into_bytes().into();
        }
        let parent_fns = &fns[..fns.len() - 1];
        hmac_with_parent(&fns[fns.len() - 1], data, &|input| eval(parent_fns, input))
    }
    eval(&fns, key)
}

fn hmac_with_parent(key: &[u8], data: &[u8], parent: &dyn Fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&parent(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = parent(&inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    parent(&outer)
}

fn create_auth_id(cmd_key: &[u8; 16]) -> [u8; 16] {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut buf = Vec::with_capacity(16);
    buf.extend_from_slice(&timestamp.to_be_bytes());
    let mut random = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut random);
    buf.extend_from_slice(&random);
    let mut crc = Crc32::new();
    crc.update(&buf);
    buf.extend_from_slice(&crc.finalize().to_be_bytes());
    let aes_key = nest_vmess(cmd_key, &[b"AES Auth ID Encryption"]);
    let cipher = Aes128::new_from_slice(&aes_key[..16]).expect("aes");
    let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(&buf);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    out
}

fn seal_header(cmd_key: &[u8; 16], header: &[u8]) -> Vec<u8> {
    let auth_id = create_auth_id(cmd_key);
    let mut nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut nonce);
    let len_key = nest_vmess(cmd_key, &[b"VMess Header AEAD Key_Length", &auth_id, &nonce]);
    let len_iv = nest_vmess(cmd_key, &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce]);
    let header_key = nest_vmess(cmd_key, &[b"VMess Header AEAD Key", &auth_id, &nonce]);
    let header_iv = nest_vmess(cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, &nonce]);
    let enc_len = Aes128Gcm::new_from_slice(&len_key[..16])
        .unwrap()
        .encrypt(
            Nonce::from_slice(&len_iv[..12]),
            Payload {
                msg: &(header.len() as u16).to_be_bytes(),
                aad: &auth_id,
            },
        )
        .unwrap();
    let enc_header = Aes128Gcm::new_from_slice(&header_key[..16])
        .unwrap()
        .encrypt(
            Nonce::from_slice(&header_iv[..12]),
            Payload {
                msg: header,
                aad: &auth_id,
            },
        )
        .unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&enc_header);
    out
}

fn encode_request_header(
    req_key: &[u8; 16],
    req_iv: &[u8; 16],
    resp_v: u8,
    security: u8,
    host: &str,
    port: u16,
) -> Vec<u8> {
    let padding_len = (rand::random::<u8>() % 16) as usize;
    let mut buf = Vec::new();
    buf.push(1);
    buf.extend_from_slice(req_iv);
    buf.extend_from_slice(req_key);
    buf.push(resp_v);
    buf.push(1);
    buf.push(((padding_len as u8) << 4) | security);
    buf.push(0);
    buf.push(1);
    buf.extend_from_slice(&port.to_be_bytes());
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        buf.push(1);
        buf.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        buf.push(3);
        buf.extend_from_slice(&ip.octets());
    } else {
        buf.push(2);
        buf.push(host.len() as u8);
        buf.extend_from_slice(host.as_bytes());
    }
    if padding_len > 0 {
        let mut padding = vec![0u8; padding_len];
        rand::thread_rng().fill_bytes(&mut padding);
        buf.extend_from_slice(&padding);
    }
    buf.extend_from_slice(&fnv1a(&buf).to_be_bytes());
    buf
}

fn fnv1a(data: &[u8]) -> u32 {
    let mut hash = 0x811c9dc5u32;
    for byte in data {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

enum BodyCipher {
    None,
    Aes(Aes128Gcm),
    ChaCha(ChaCha20Poly1305),
}

impl BodyCipher {
    fn new(security: u8, key: &[u8; 16]) -> Self {
        match security {
            3 => Self::Aes(Aes128Gcm::new_from_slice(key).unwrap()),
            4 => {
                let t1 = Md5::digest(key);
                let t2 = Md5::digest(&t1);
                let mut full = [0u8; 32];
                full[..16].copy_from_slice(&t1);
                full[16..].copy_from_slice(&t2);
                Self::ChaCha(ChaCha20Poly1305::new_from_slice(&full).unwrap())
            }
            _ => Self::None,
        }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::None => 0,
            _ => 16,
        }
    }

    fn seal(&self, nonce: &[u8; 12], payload: &[u8]) -> Vec<u8> {
        match self {
            Self::None => payload.to_vec(),
            Self::Aes(cipher) => cipher.encrypt(Nonce::from_slice(nonce), payload).unwrap(),
            Self::ChaCha(cipher) => cipher
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), payload)
                .unwrap(),
        }
    }

    fn open(&self, nonce: &[u8; 12], payload: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Self::None => Ok(payload.to_vec()),
            Self::Aes(cipher) => cipher
                .decrypt(Nonce::from_slice(nonce), payload)
                .map_err(|_| "vmess body decrypt failed".into()),
            Self::ChaCha(cipher) => cipher
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), payload)
                .map_err(|_| "vmess body decrypt failed".into()),
        }
    }
}

fn chunk_nonce(count: u16, iv: &[u8; 16]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..2].copy_from_slice(&count.to_be_bytes());
    nonce[2..].copy_from_slice(&iv[2..12]);
    nonce
}

async fn handshake_and_pump(
    mut upstream: BoxStream,
    uuid: &str,
    security: u8,
    host: &str,
    port: u16,
) -> Result<DuplexStream, String> {
    let cmd = cmd_key(uuid)?;
    let mut req_key = [0u8; 16];
    let mut req_iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut req_key);
    rand::thread_rng().fill_bytes(&mut req_iv);
    let resp_v = rand::random::<u8>();
    let header = encode_request_header(&req_key, &req_iv, resp_v, security, host, port);
    upstream
        .write_all(&seal_header(&cmd, &header))
        .await
        .map_err(|e| e.to_string())?;

    let resp_key_full = Sha256::digest(req_key);
    let resp_iv_full = Sha256::digest(req_iv);
    let mut resp_key = [0u8; 16];
    let mut resp_iv = [0u8; 16];
    resp_key.copy_from_slice(&resp_key_full[..16]);
    resp_iv.copy_from_slice(&resp_iv_full[..16]);
    let (client, bridge) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let _ = pump(upstream, bridge, security, req_key, req_iv, resp_key, resp_iv, resp_v).await;
    });
    Ok(client)
}

async fn read_response_header_split<R: AsyncRead + Unpin>(
    upstream: &mut R,
    resp_v: u8,
    resp_key: &[u8; 16],
    resp_iv: &[u8; 16],
) -> Result<(), String> {
    let len_key = nest_vmess(resp_key, &[b"AEAD Resp Header Len Key"]);
    let len_iv = nest_vmess(resp_iv, &[b"AEAD Resp Header Len IV"]);
    let mut enc_len = [0u8; 18];
    upstream
        .read_exact(&mut enc_len)
        .await
        .map_err(|e| e.to_string())?;
    let plain = Aes128Gcm::new_from_slice(&len_key[..16])
        .unwrap()
        .decrypt(Nonce::from_slice(&len_iv[..12]), enc_len.as_ref())
        .map_err(|_| "vmess response length decrypt failed".to_string())?;
    let header_len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
    let header_key = nest_vmess(resp_key, &[b"AEAD Resp Header Key"]);
    let header_iv = nest_vmess(resp_iv, &[b"AEAD Resp Header IV"]);
    let mut enc_header = vec![0u8; header_len + 16];
    upstream
        .read_exact(&mut enc_header)
        .await
        .map_err(|e| e.to_string())?;
    let header = Aes128Gcm::new_from_slice(&header_key[..16])
        .unwrap()
        .decrypt(Nonce::from_slice(&header_iv[..12]), enc_header.as_ref())
        .map_err(|_| "vmess response header decrypt failed".to_string())?;
    if header.first().copied() != Some(resp_v) {
        return Err("unexpected vmess response header".into());
    }
    Ok(())
}

async fn pump(
    upstream: BoxStream,
    bridge: DuplexStream,
    security: u8,
    req_key: [u8; 16],
    req_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_v: u8,
) -> Result<(), String> {
    let write_cipher = BodyCipher::new(security, &req_key);
    let read_cipher = BodyCipher::new(security, &resp_key);
    let (mut remote_read, mut remote_write) = tokio::io::split(upstream);
    let (mut local_read, mut local_write) = tokio::io::split(bridge);
    let uplink = async {
        let mut count = 0u16;
        let mut buf = vec![0u8; CHUNK - write_cipher.overhead()];
        loop {
            let n = local_read.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            let sealed = write_cipher.seal(&chunk_nonce(count, &req_iv), &buf[..n]);
            count = count.wrapping_add(1);
            remote_write
                .write_all(&(sealed.len() as u16).to_be_bytes())
                .await
                .map_err(|e| e.to_string())?;
            remote_write
                .write_all(&sealed)
                .await
                .map_err(|e| e.to_string())?;
        }
        remote_write.shutdown().await.map_err(|e| e.to_string())
    };
    let downlink = async {
        read_response_header_split(&mut remote_read, resp_v, &resp_key, &resp_iv).await?;
        let mut count = 0u16;
        loop {
            let mut len_buf = [0u8; 2];
            if remote_read.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            if len == 0 || len > 17 * 1024 {
                return Err("invalid vmess chunk".into());
            }
            let mut sealed = vec![0u8; len];
            remote_read
                .read_exact(&mut sealed)
                .await
                .map_err(|e| e.to_string())?;
            let plain = read_cipher.open(&chunk_nonce(count, &resp_iv), &sealed)?;
            count = count.wrapping_add(1);
            if plain.is_empty() {
                break;
            }
            local_write
                .write_all(&plain)
                .await
                .map_err(|e| e.to_string())?;
        }
        local_write.shutdown().await.map_err(|e| e.to_string())
    };
    tokio::try_join!(uplink, downlink)?;
    Ok(())
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_key_matches_known_uuid_shape() {
        let key = cmd_key("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        assert_eq!(
            key,
            [
                0xb5, 0x0d, 0x91, 0x6a, 0xc0, 0xce, 0xc0, 0x67, 0x98, 0x1a, 0xf8, 0xe5, 0xf3, 0x8a,
                0x75, 0x8f
            ]
        );
    }

    #[test]
    fn kdf_is_deterministic() {
        let a = nest_vmess(b"0123456789abcdef", &[b"AES Auth ID Encryption"]);
        let b = nest_vmess(b"0123456789abcdef", &[b"AES Auth ID Encryption"]);
        assert_eq!(a, b);
        assert_ne!(a, nest_vmess(b"0123456789abcdef", &[b"other"]));
    }
}
