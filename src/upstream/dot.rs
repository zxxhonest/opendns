use anyhow::{anyhow, Context};
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub async fn query_dot(
    host: &str,
    port: u16,
    sni: &str,
    query: &[u8],
    tls_config: Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    if query.len() > u16::MAX as usize {
        return Err(anyhow!("DNS query exceeds 65535 bytes"));
    }

    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|_| anyhow!("invalid TLS SNI server name: '{sni}'"))?;

    let fut = async {
        let tcp = match host.parse::<std::net::IpAddr>() {
            Ok(ip) => TcpStream::connect(SocketAddr::new(ip, port)).await,
            Err(_) => TcpStream::connect((host, port)).await,
        }
        .with_context(|| format!("DoT TCP connect to {host}:{port} failed"))?;
        let _ = tcp.set_nodelay(true);

        let connector = TlsConnector::from(tls_config);
        let mut tls_stream = connector
            .connect(server_name, tcp)
            .await
            .with_context(|| format!("DoT TLS handshake with {sni} ({host}:{port}) failed"))?;

        let len_prefix = (query.len() as u16).to_be_bytes();
        tls_stream.write_all(&len_prefix).await?;
        tls_stream.write_all(query).await?;
        tls_stream.flush().await?;

        let mut resp_len_buf = [0u8; 2];
        tls_stream.read_exact(&mut resp_len_buf).await?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        if resp_len < 12 {
            return Err(anyhow!("short DoT DNS response ({resp_len} bytes)"));
        }

        let mut resp = vec![0u8; resp_len];
        tls_stream.read_exact(&mut resp).await?;
        let _ = tls_stream.shutdown().await;
        Ok(resp)
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow!("DoT query to tls://{host}:{port} timed out"))?
}
