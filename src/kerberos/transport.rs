use super::*;

//
// Shared TCP transport
//

pub(super) async fn send_kerberos_tcp(dc: &str, port: u16, req: &[u8]) -> Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let addr = format!("{}:{}", dc, port);
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr))
        .await
        .map_err(|_| anyhow!("KDC TCP connect timeout to {}", addr))?
        .map_err(|e| anyhow!("KDC TCP connect: {}", e))?;

    let len = req.len() as u32;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(req).await?;

    let mut len_buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| anyhow!("KDC response length read timeout"))??;

    let resp_len = u32::from_be_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > 65536 {
        return Err(anyhow!("Unexpected KDC response length: {}", resp_len));
    }

    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut resp))
        .await
        .map_err(|_| anyhow!("KDC response body read timeout"))??;

    Ok(resp)
}
