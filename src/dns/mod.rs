pub mod handler;
pub mod packet;

use anyhow::Context;
use handler::AppState;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

pub struct BoundDnsListeners {
    pub udp_sockets: Vec<Arc<UdpSocket>>,
    pub tcp_listeners: Vec<TcpListener>,
    pub bound_addrs: Vec<SocketAddr>,
}

pub fn bind_dns_listeners(listen_addresses: &[String], port: u16) -> anyhow::Result<BoundDnsListeners> {
    let mut udp_sockets = Vec::new();
    let mut tcp_listeners = Vec::new();
    let mut bound_addrs = Vec::new();

    for addr_str in listen_addresses {
        let ip: IpAddr = addr_str.parse()?;
        let sa = SocketAddr::new(ip, port);

        // UDP socket with SO_REUSEADDR
        let udp_sock = Socket::new(Domain::for_address(sa), Type::DGRAM, Some(Protocol::UDP))?;
        let _ = udp_sock.set_reuse_address(true);
        if ip.is_ipv6() {
            let _ = udp_sock.set_only_v6(true);
        }
        udp_sock.set_nonblocking(true)?;
        udp_sock
            .bind(&sa.into())
            .with_context(|| format!("failed to bind DNS UDP on {sa}"))?;
        let std_udp: std::net::UdpSocket = udp_sock.into();
        let actual_addr = std_udp.local_addr()?;
        udp_sockets.push(Arc::new(UdpSocket::from_std(std_udp)?));

        // TCP listener bound to the same port (especially important when port=0 in tests)
        let tcp_sa = SocketAddr::new(ip, actual_addr.port());
        let tcp_sock = Socket::new(Domain::for_address(tcp_sa), Type::STREAM, Some(Protocol::TCP))?;
        let _ = tcp_sock.set_reuse_address(true);
        if ip.is_ipv6() {
            let _ = tcp_sock.set_only_v6(true);
        }
        tcp_sock.set_nonblocking(true)?;
        tcp_sock
            .bind(&tcp_sa.into())
            .with_context(|| format!("failed to bind DNS TCP on {tcp_sa}"))?;
        tcp_sock.listen(128)?;
        let std_tcp: std::net::TcpListener = tcp_sock.into();
        tcp_listeners.push(TcpListener::from_std(std_tcp)?);

        bound_addrs.push(actual_addr);
    }

    Ok(BoundDnsListeners {
        udp_sockets,
        tcp_listeners,
        bound_addrs,
    })
}

pub fn spawn_dns_servers(
    state: Arc<AppState>,
    listeners: BoundDnsListeners,
    shutdown: watch::Receiver<bool>,
) {
    for udp in listeners.udp_sockets {
        let st = state.clone();
        let mut rx = shutdown.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    recv = udp.recv_from(&mut buf) => {
                        match recv {
                            Ok((len, peer)) => {
                                let pkt = buf[..len].to_vec();
                                let sock = udp.clone();
                                let st2 = st.clone();
                                tokio::spawn(async move {
                                    if let Some(resp) = st2.handle_dns_bytes(&pkt, peer.ip().to_string(), false).await {
                                        let _ = sock.send_to(&resp, peer).await;
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::warn!("UDP recv error: {e}");
                            }
                        }
                    }
                    _ = rx.changed() => break,
                }
            }
        });
    }

    for tcp in listeners.tcp_listeners {
        let st = state.clone();
        let mut rx = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accepted = tcp.accept() => {
                        match accepted {
                            Ok((mut stream, peer)) => {
                                let st2 = st.clone();
                                tokio::spawn(async move {
                                    let _ = stream.set_nodelay(true);
                                    let mut len_buf = [0u8; 2];
                                    while let Ok(Ok(_)) = tokio::time::timeout(
                                        std::time::Duration::from_secs(15),
                                        stream.read_exact(&mut len_buf),
                                    )
                                    .await
                                    {
                                        let msg_len = u16::from_be_bytes(len_buf) as usize;
                                        if msg_len == 0 || msg_len > 65535 {
                                            break;
                                        }
                                        let mut msg_buf = vec![0u8; msg_len];
                                        if stream.read_exact(&mut msg_buf).await.is_err() {
                                            break;
                                        }
                                        if let Some(resp) = st2
                                            .handle_dns_bytes(&msg_buf, peer.ip().to_string(), true)
                                            .await
                                        {
                                            let out_len = (resp.len() as u16).to_be_bytes();
                                            if stream.write_all(&out_len).await.is_err() {
                                                break;
                                            }
                                            if stream.write_all(&resp).await.is_err() {
                                                break;
                                            }
                                            let _ = stream.flush().await;
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::warn!("TCP accept error: {e}");
                            }
                        }
                    }
                    _ = rx.changed() => break,
                }
            }
        });
    }
}
