use anyhow::{anyhow, Context};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub async fn query_tcp(addr: SocketAddr, query: &[u8], timeout: Duration) -> anyhow::Result<Vec<u8>> {
    if query.len() > u16::MAX as usize {
        return Err(anyhow!("DNS query exceeds 65535 bytes"));
    }
    let fut = async {
        let mut stream = TcpStream::connect(addr)
            .await
            .with_context(|| format!("TCP connect to {addr} failed"))?;
        let _ = stream.set_nodelay(true);

        let len_prefix = (query.len() as u16).to_be_bytes();
        stream.write_all(&len_prefix).await?;
        stream.write_all(query).await?;
        stream.flush().await?;

        let mut resp_len_buf = [0u8; 2];
        stream.read_exact(&mut resp_len_buf).await?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        if resp_len < 12 {
            return Err(anyhow!("short TCP DNS response ({resp_len} bytes)"));
        }

        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        Ok(resp)
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow!("TCP query to {addr} timed out"))?
}
