pub mod config;
pub mod log;
pub mod profile;
pub mod proxy;
pub mod tunnel;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::watch;

pub(crate) async fn wait_true(rx: &mut watch::Receiver<bool>) {
    if rx.wait_for(|&v| v).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Sends a minimal HTTP/1.1 GET with `Connection: close` and returns the status code.
pub async fn http1_get_status<S>(
    mut stream: S,
    host: &str,
    path_and_query: &str,
) -> Result<u16, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = format!("GET {path_and_query} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write request: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("flush request: {e}"))?;

    let mut line = String::new();
    BufReader::with_capacity(512, stream.take(512))
        .read_line(&mut line)
        .await
        .map_err(|e| format!("read response: {e}"))?;
    if !line.ends_with('\n') {
        return Err(format!("incomplete status line: {}", line.trim()));
    }

    let mut parts = line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err(format!("unexpected status line: {}", line.trim()));
    }
    parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("unexpected status line: {}", line.trim()))
}
