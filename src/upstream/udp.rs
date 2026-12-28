use super::tcp::query_tcp;
use anyhow::{anyhow, Context};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

pub async fn query_udp(addr: SocketAddr, query: &[u8], timeout: Duration) -> anyhow::Result<Vec<u8>> {
    let bind_addr = match addr {
        SocketAddr::V4(_) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
        SocketAddr::V6(_) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
    };

    let socket = UdpSocket::bind(bind_addr)
        .await
        .with_context(|| format!("UDP bind {bind_addr} failed"))?;

    let fut = async {
        socket.send_to(query, addr).await?;
        let mut buf = vec![0u8; 4096];
        let (n, _) = socket.recv_from(&mut buf).await?;
        if n < 12 {
            return Err(anyhow!("short UDP DNS response ({n} bytes)"));
        }
        buf.truncate(n);
        Ok(buf)
    };

    let resp = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow!("UDP query to {addr} timed out"))??;

    // RFC 1035: check TC (truncation) bit in header byte 2 (0x02). If truncated, retry over TCP.
    if (resp[2] & 0x02) != 0 {
        tracing::debug!("UDP response from {addr} was truncated (TC=1), falling back to TCP");
        return query_tcp(addr, query, timeout).await;
    }

    Ok(resp)
}
