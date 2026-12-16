use std::net::SocketAddr;
use std::os::fd::AsRawFd;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::engine::ProtectFn;

pub async fn connect_tcp(addr: SocketAddr, protect: &Option<ProtectFn>) -> std::io::Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    protect_fd(socket.as_raw_fd(), protect)?;
    socket.connect(addr).await
}

pub async fn bind_udp(protect: &Option<ProtectFn>) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    socket.bind(&"0.0.0.0:0".parse::<SocketAddr>().unwrap().into())?;
    protect_fd(socket.as_raw_fd(), protect)?;
    UdpSocket::from_std(socket.into())
}

pub fn protect_fd(fd: i32, protect: &Option<ProtectFn>) -> std::io::Result<()> {
    let Some(protect) = protect else {
        return Ok(());
    };
    let code = protect(fd);
    if code == 0 {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("protect fd {fd} failed with {code}"),
        ))
    }
}

pub async fn resolve(host: &str, port: u16) -> std::io::Result<SocketAddr> {
    let addrs = resolve_all(host, port).await?;
    addrs.into_iter().next().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, format!("no address for {host}"))
    })
}

pub async fn resolve_ipv4(host: &str, port: u16) -> std::io::Result<SocketAddr> {
    let addrs = resolve_all(host, port).await?;
    addrs.into_iter().find(SocketAddr::is_ipv4).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no ipv4 address for {host}"),
        )
    })
}

pub async fn resolve_all(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no address for {host}"),
        ));
    }
    Ok(addrs)
}
