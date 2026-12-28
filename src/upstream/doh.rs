use anyhow::anyhow;
use std::time::Duration;

pub async fn query_doh(
    client: &reqwest::Client,
    url: &str,
    query: &[u8],
    timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    let resp = client
        .post(url)
        .timeout(timeout)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(query.to_vec())
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                anyhow!("DoH request to {url} timed out")
            } else {
                anyhow!("DoH request to {url} failed: {e}")
            }
        })?;

    let status = resp.status();
    if !status.is_success() {
        return Err(anyhow!("DoH server {url} returned HTTP {status}"));
    }

    let bytes = resp.bytes().await?;
    if bytes.len() < 12 {
        return Err(anyhow!("short DoH DNS response ({} bytes)", bytes.len()));
    }
    Ok(bytes.to_vec())
}
