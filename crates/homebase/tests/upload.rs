//! A 200 MiB upload must stream through the gateway without being held in
//! memory. This lives in its own test binary so the process's peak memory
//! reflects this one transfer.

mod common;

use std::time::Duration;

use bytes::Bytes;
use common::{CLIENT_KEY, config_for, spawn_gateway, spawn_mock};

const CHUNK: usize = 64 * 1024;
const CHUNKS: u64 = 3200; // 200 MiB
static PAYLOAD: [u8; CHUNK] = [0x5a; CHUNK];

/// Peak resident set size of this process, in bytes.
fn peak_rss() -> u64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    assert_eq!(rc, 0);
    let max = usage.ru_maxrss as u64;
    // macOS reports bytes; Linux reports kilobytes.
    if cfg!(target_os = "macos") {
        max
    } else {
        max * 1024
    }
}

#[tokio::test]
async fn a_large_upload_streams_through_with_flat_memory() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;
    let http = reqwest::Client::new();
    let url = format!("http://{gw}/mock/v1/embeddings");

    // Warm up connections and allocator arenas so they are in the baseline.
    let warm = http
        .post(&url)
        .header("authorization", format!("Bearer {CLIENT_KEY}"))
        .body(vec![0u8; 1024 * 1024])
        .send()
        .await
        .unwrap();
    assert_eq!(warm.text().await.unwrap(), (1024 * 1024).to_string());
    let baseline = peak_rss();

    // After the first chunk, the client refuses to send any more until the
    // provider has received bytes. A gateway that collected the whole body
    // before forwarding would never get that far.
    let seen = mock.upload_seen.clone();
    let body = futures_util::stream::unfold(0u64, move |i| {
        let seen = seen.clone();
        async move {
            if i >= CHUNKS {
                return None;
            }
            if i == 1 {
                tokio::time::timeout(Duration::from_secs(5), seen.notified())
                    .await
                    .expect("the provider saw no bytes until the whole body had been sent");
            }
            Some((Ok::<_, std::io::Error>(Bytes::from_static(&PAYLOAD)), i + 1))
        }
    });

    let resp = http
        .post(&url)
        .header("authorization", format!("Bearer {CLIENT_KEY}"))
        .header("content-type", "application/octet-stream")
        .body(reqwest::Body::wrap_stream(body))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.text().await.unwrap(),
        (CHUNKS * CHUNK as u64).to_string()
    );

    let growth = peak_rss().saturating_sub(baseline);
    println!(
        "peak memory grew by {:.1} MiB during a 200 MiB upload",
        growth as f64 / 1048576.0
    );
    assert!(
        growth < 32 * 1024 * 1024,
        "memory grew by {} MiB while relaying 200 MiB",
        growth / 1048576
    );
}
