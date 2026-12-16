use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::engine::Engine;

pub async fn serve_mixed(engine: Arc<Engine>, port: u16) -> std::io::Result<()> {
    if port == 0 {
        return Ok(());
    }
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await?;
    engine.log(1, &format!("mixed listener on 127.0.0.1:{port}"));
    loop {
        let (stream, _) = listener.accept().await?;
        let engine = engine.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_client(engine, stream).await {
                eprintln!("mixed client error: {err}");
            }
        });
    }
}

async fn handle_client(engine: Arc<Engine>, mut stream: TcpStream) -> std::io::Result<()> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;
    if first[0] == 0x05 {
        handle_socks(engine, stream).await
    } else {
        handle_http(engine, stream, first[0]).await
    }
}

async fn handle_socks(engine: Arc<Engine>, mut inbound: TcpStream) -> std::io::Result<()> {
    let mut nmethods = [0u8; 1];
    inbound.read_exact(&mut nmethods).await?;
    let mut methods = vec![0u8; nmethods[0] as usize];
    inbound.read_exact(&mut methods).await?;
    inbound.write_all(&[0x05, 0x00]).await?;

    let mut head = [0u8; 4];
    inbound.read_exact(&mut head).await?;
    if head[1] != 0x01 {
        inbound
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    }
    let (host, port) = read_socks_addr(&mut inbound, head[3]).await?;
    match engine.dial_tcp(&host, port).await {
        Ok(mut remote) => {
            inbound
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut remote).await;
            Ok(())
        }
        Err(err) => {
            inbound
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            Err(std::io::Error::new(std::io::ErrorKind::Other, err))
        }
    }
}

async fn read_socks_addr(stream: &mut TcpStream, atyp: u8) -> std::io::Result<(String, u16)> {
    let host = match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut host = vec![0u8; len[0] as usize];
            stream.read_exact(&mut host).await?;
            String::from_utf8_lossy(&host).into_owned()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unsupported socks address",
            ))
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok((host, u16::from_be_bytes(port)))
}

async fn handle_http(engine: Arc<Engine>, mut inbound: TcpStream, first: u8) -> std::io::Result<()> {
    let mut buf = vec![first];
    let mut byte = [0u8; 1];
    while buf.len() < 8192 {
        inbound.read_exact(&mut byte).await?;
        buf.push(byte[0]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let request = lines.next().unwrap_or("");
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_connect(target)?;
        let mut remote = engine
            .dial_tcp(&host, port)
            .await
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::Other, err))?;
        inbound
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut remote).await;
        return Ok(());
    }
    inbound
        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
        .await?;
    Ok(())
}

fn split_connect(target: &str) -> std::io::Result<(String, u16)> {
    let (host, port) = target.rsplit_once(':').ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "CONNECT target missing port")
    })?;
    let port = port.parse().map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "CONNECT target bad port")
    })?;
    Ok((host.trim_matches(|c| c == '[' || c == ']').to_string(), port))
}
