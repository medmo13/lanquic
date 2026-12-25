use crate::daemon::LanNode;
use crate::protocol::MessageKind;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyStats {
    pub samples_ms: Vec<f64>,
    pub min_ms: f64,
    pub median_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaneBenchResult {
    pub lanes: usize,
    pub total_bytes: u64,
    pub elapsed_ms: f64,
    pub mb_per_sec: f64,
    pub mib_per_sec: f64,
    pub chunks_skipped: u32,
    pub total_chunks: u32,
    pub loaded_chat_latency: Option<LatencyStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub target: String,
    pub size_mib: u64,
    pub idle_chat_latency: LatencyStats,
    pub lane_results: Vec<LaneBenchResult>,
    pub delta_resend: LaneBenchResult,
}

pub fn summarize_latency(mut samples_ms: Vec<f64>) -> LatencyStats {
    samples_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = samples_ms.len();
    if n == 0 {
        return LatencyStats {
            samples_ms,
            min_ms: 0.0,
            median_ms: 0.0,
            p95_ms: 0.0,
            max_ms: 0.0,
        };
    }
    let min_ms = samples_ms[0];
    let max_ms = samples_ms[n - 1];
    let median_ms = samples_ms[n / 2];
    let p95_idx = ((n as f64) * 0.95).ceil() as usize;
    let p95_ms = samples_ms[p95_idx.min(n).saturating_sub(1)];
    LatencyStats {
        samples_ms,
        min_ms,
        median_ms,
        p95_ms,
        max_ms,
    }
}

/// Deterministic fast pseudo-random payload generator (no external RNG crate needed).
pub fn create_random_bench_file(path: &Path, size_bytes: u64) -> Result<()> {
    let mut f = File::create(path)?;
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut buf = vec![0u8; 1024 * 1024];
    let mut written = 0u64;
    while written < size_bytes {
        let to_write = ((size_bytes - written) as usize).min(buf.len());
        for chunk in buf[..to_write].chunks_exact_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        f.write_all(&buf[..to_write])?;
        written += to_write as u64;
    }
    f.sync_data()?;
    Ok(())
}

pub async fn run_bench(
    node: &LanNode,
    target: SocketAddr,
    size_mib: u64,
    lanes_list: Vec<usize>,
) -> Result<BenchReport> {
    // Warm up mTLS QUIC handshake.
    let _ = node.ping(target, 0).await?;

    // 1. Idle chat RTT (30 messages).
    let mut idle_samples = Vec::with_capacity(30);
    for i in 0..30 {
        let (rtt, _) = node
            .send_message(target, MessageKind::Chat, format!("bench-idle-{i}"))
            .await?;
        idle_samples.push(rtt.as_secs_f64() * 1000.0);
    }
    let idle_chat_latency = summarize_latency(idle_samples);

    let size_bytes = size_mib * 1024 * 1024;
    let tmp_dir = std::env::temp_dir().join("lanquic-bench");
    fs::create_dir_all(&tmp_dir)?;

    let mut lane_results = Vec::new();
    let mut last_file_path = None;

    for lanes in lanes_list {
        // Unique filename per lane so each transfer is cold (0 chunks skipped).
        let fpath = tmp_dir.join(format!("bench_{size_mib}m_lanes{lanes}_{}.bin", std::process::id()));
        create_random_bench_file(&fpath, size_bytes)?;

        // Spawn concurrent priority chat probes during the file transfer.
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = stop.clone();
        let node_c = node.clone();
        let chat_handle = tokio::spawn(async move {
            let mut loaded = Vec::new();
            let mut idx = 0u32;
            while !stop_c.load(Ordering::Relaxed) && idx < 40 {
                if let Ok((rtt, _)) = node_c
                    .send_message(
                        target,
                        MessageKind::Chat,
                        format!("bench-loaded-l{lanes}-{idx}"),
                    )
                    .await
                {
                    loaded.push(rtt.as_secs_f64() * 1000.0);
                }
                idx += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            loaded
        });

        let summaries = node.send_path(target, &fpath, lanes).await?;
        stop.store(true, Ordering::Relaxed);
        let loaded_samples = chat_handle.await.unwrap_or_default();
        let s = &summaries[0];

        lane_results.push(LaneBenchResult {
            lanes,
            total_bytes: s.total_bytes,
            elapsed_ms: s.elapsed_ms,
            mb_per_sec: s.mb_per_sec,
            mib_per_sec: s.mib_per_sec,
            chunks_skipped: s.chunks_skipped,
            total_chunks: s.total_chunks,
            loaded_chat_latency: if loaded_samples.is_empty() {
                None
            } else {
                Some(summarize_latency(loaded_samples))
            },
        });
        last_file_path = Some(fpath);
    }

    // 3. Delta re-send of the last file (all chunks already present on target!).
    let delta_path = last_file_path.unwrap();
    let delta_s = &node.send_path(target, &delta_path, 8).await?[0];
    let delta_resend = LaneBenchResult {
        lanes: 8,
        total_bytes: delta_s.total_bytes,
        elapsed_ms: delta_s.elapsed_ms,
        mb_per_sec: delta_s.mb_per_sec,
        mib_per_sec: delta_s.mib_per_sec,
        chunks_skipped: delta_s.chunks_skipped,
        total_chunks: delta_s.total_chunks,
        loaded_chat_latency: None,
    };

    let _ = fs::remove_dir_all(&tmp_dir);

    Ok(BenchReport {
        target: target.to_string(),
        size_mib,
        idle_chat_latency,
        lane_results,
        delta_resend,
    })
}
