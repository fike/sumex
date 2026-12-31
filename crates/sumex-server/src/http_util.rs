// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt};

static JITTER_SEQ: AtomicU64 = AtomicU64::new(0);

fn random_u64() -> u64 {
    let seq = JITTER_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(seq);
    hasher.write_u128(nanos);
    hasher.finish()
}

/// Adds uniform-ish bounded jitter in `[0, max_jitter_ms]` to `base_ms` without extra crates.
pub fn add_bounded_jitter_ms(base_ms: u64, max_jitter_ms: u64) -> u64 {
    if max_jitter_ms == 0 {
        return base_ms;
    }
    let span = max_jitter_ms.saturating_add(1);
    base_ms.saturating_add(random_u64() % span)
}

/// Adds bounded positive jitter in `[0, max(base / 4, 1ms)]` clamped to `max`.
pub fn jittered_backoff(base: Duration, max: Duration) -> Duration {
    let floor = base.min(max);
    if base.is_zero() || max.is_zero() {
        return floor;
    }
    let base_ms = u64::try_from(base.as_millis()).unwrap_or(u64::MAX);
    let max_ms = u64::try_from(max.as_millis()).unwrap_or(u64::MAX);
    let jitter_cap_ms = (base_ms / 4).max(1);
    Duration::from_millis(add_bounded_jitter_ms(base_ms, jitter_cap_ms).min(max_ms))
}

pub const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
pub const MAX_API_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Reads an HTTP response body up to `max_bytes`, failing closed on oversized `Content-Length` or streamed chunks.
pub async fn read_capped_bytes(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        anyhow::bail!("HTTP response Content-Length {len} exceeds cap of {max_bytes} bytes");
    }
    let cap = resp
        .content_length()
        .and_then(|l| usize::try_from(l).ok())
        .map(|l| l.min(max_bytes))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    while let Some(chunk) = resp.chunk().await.context("read HTTP response chunk")? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            anyhow::bail!("HTTP response body exceeded cap of {max_bytes} bytes");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Reads an HTTP response body up to `max_bytes` and decodes it lossily as UTF-8.
pub async fn read_capped_text(resp: reqwest::Response, max_bytes: usize) -> Result<String> {
    let bytes = read_capped_bytes(resp, max_bytes).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Reads an HTTP response body up to `max_bytes` and deserializes it as JSON.
pub async fn read_capped_json<T: DeserializeOwned>(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<T> {
    let bytes = read_capped_bytes(resp, max_bytes).await?;
    serde_json::from_slice(&bytes).context("decode capped JSON HTTP response")
}

/// Reads from an async reader up to `max_bytes`, returning `(bytes, truncated)`.
pub async fn read_capped_reader<R: AsyncRead + Unpin>(
    reader: R,
    max_bytes: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    let _ = reader.take(limit).read_to_end(&mut buf).await?;
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        Ok((buf, true))
    } else {
        Ok((buf, false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::header;
    use axum::response::Response;
    use axum::routing::get;

    #[tokio::test]
    async fn issue_204_http_util_caps_content_length_chunked_and_reader() {
        let app = Router::new()
            .route("/json", get(|| async { r#"{"ok":true}"# }))
            .route(
                "/big-cl",
                get(|| async {
                    Response::builder()
                        .header(header::CONTENT_LENGTH, "1024")
                        .body(Body::from(vec![b'a'; 1024]))
                        .unwrap()
                }),
            )
            .route(
                "/big-stream",
                get(|| async {
                    let s = futures::stream::iter(vec![
                        Ok::<_, std::io::Error>(axum::body::Bytes::from(vec![b'x'; 64])),
                        Ok::<_, std::io::Error>(axum::body::Bytes::from(vec![b'y'; 64])),
                    ]);
                    Body::from_stream(s)
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(DEFAULT_HTTP_CONNECT_TIMEOUT)
            .timeout(DEFAULT_HTTP_REQUEST_TIMEOUT)
            .build()
            .unwrap();

        let ok_json: serde_json::Value = read_capped_json(
            client
                .get(format!("http://{addr}/json"))
                .send()
                .await
                .unwrap(),
            64,
        )
        .await
        .unwrap();
        assert_eq!(ok_json["ok"], true);

        let txt = read_capped_text(
            client
                .get(format!("http://{addr}/json"))
                .send()
                .await
                .unwrap(),
            64,
        )
        .await
        .unwrap();
        assert!(txt.contains("true"));

        let cl_err = read_capped_bytes(
            client
                .get(format!("http://{addr}/big-cl"))
                .send()
                .await
                .unwrap(),
            128,
        )
        .await
        .unwrap_err();
        assert!(cl_err.to_string().contains("Content-Length"));

        let stream_err = read_capped_bytes(
            client
                .get(format!("http://{addr}/big-stream"))
                .send()
                .await
                .unwrap(),
            100,
        )
        .await
        .unwrap_err();
        assert!(stream_err.to_string().contains("exceeded cap"));

        let (small, trunc_small) = read_capped_reader(std::io::Cursor::new(b"hello"), 10)
            .await
            .unwrap();
        assert_eq!(small, b"hello");
        assert!(!trunc_small);

        let (capped, trunc_capped) = read_capped_reader(std::io::Cursor::new(b"0123456789"), 4)
            .await
            .unwrap();
        assert_eq!(capped, b"0123");
        assert!(trunc_capped);
    }

    #[test]
    fn issue_406_jittered_backoff_stays_bounded_and_spreads() {
        assert_eq!(add_bounded_jitter_ms(100, 0), 100);
        assert_eq!(
            jittered_backoff(Duration::ZERO, Duration::from_secs(1)),
            Duration::ZERO
        );
        let mut seen = std::collections::HashSet::new();
        for _ in 0..32 {
            let v = add_bounded_jitter_ms(100, 40);
            assert!((100..=140).contains(&v), "out of bounds: {v}");
            seen.insert(v);
            let d = jittered_backoff(Duration::from_millis(200), Duration::from_millis(220));
            assert!(
                (Duration::from_millis(200)..=Duration::from_millis(220)).contains(&d),
                "backoff out of bounds: {d:?}"
            );
        }
        assert!(seen.len() > 1, "expected non-constant jitter spread");
    }
}
