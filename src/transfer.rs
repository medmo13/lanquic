use crate::crypto::{compute_auth_mac, peer_cert_der, Identity};
use crate::protocol::{
    read_frame, sanitize_rel_path, write_bytes_blob, write_frame, ChunkAck,
    ChunkHeader, CommitAck, FileCommit, FileManifest, ManifestAck, NodeEvent, StreamKind,
    CHUNK_SIZE,
};
use anyhow::{anyhow, bail, Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferSummary {
    pub transfer_id: String,
    pub file_name: String,
    pub total_bytes: u64,
    pub bytes_sent: u64,
    pub total_chunks: u32,
    pub chunks_skipped: u32,
    pub lanes: usize,
    pub elapsed_ms: f64,
    pub mb_per_sec: f64,
    pub mib_per_sec: f64,
    pub blake3_hex: String,
    pub saved_path: String,
}

pub struct ActiveRxTransfer {
    pub transfer_id: String,
    pub file_name: String,
    pub final_path: PathBuf,
    pub part_path: PathBuf,
    pub file: Arc<File>,
    pub total_size: u64,
    pub chunk_size: u32,
    pub file_blake3: [u8; 32],
    pub chunk_hashes: Vec<[u8; 32]>,
    pub skipped_chunks: u32,
    pub remaining: HashSet<u32>,
    pub bytes_received: AtomicU64,
    pub started: Instant,
}

pub type RxTransferMap = Arc<Mutex<HashMap<String, Arc<Mutex<ActiveRxTransfer>>>>>;

/// Hashes all chunks of a file in parallel using rayon + blake3.
pub fn hash_file_chunks(path: &Path, chunk_size: usize) -> Result<(u64, [u8; 32], Vec<[u8; 32]>)> {
    let meta = fs::metadata(path).with_context(|| format!("stat failed: {}", path.display()))?;
    let total_size = meta.len();
    if total_size == 0 {
        let empty = *blake3::hash(&[]).as_bytes();
        return Ok((0, empty, Vec::new()));
    }

    let n_chunks = ((total_size as usize) + chunk_size - 1) / chunk_size;
    let file = Arc::new(File::open(path)?);
    let chunk_hashes: Result<Vec<[u8; 32]>> = (0..n_chunks)
        .into_par_iter()
        .map(|idx| {
            let offset = (idx * chunk_size) as u64;
            let len = ((total_size - offset) as usize).min(chunk_size);
            let mut buf = vec![0u8; len];
            file.read_exact_at(&mut buf, offset)?;
            Ok(*blake3::hash(&buf).as_bytes())
        })
        .collect();
    let chunk_hashes = chunk_hashes?;

    // Compute full-file BLAKE3 using rayon multi-core streaming over the file.
    let mut full_hasher = blake3::Hasher::new();
    let mut f = File::open(path)?;
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        full_hasher.update_rayon(&buf[..n]);
    }
    let file_blake3 = *full_hasher.finalize().as_bytes();
    Ok((total_size, file_blake3, chunk_hashes))
}

fn check_existing_chunks(
    path: &Path,
    total_size: u64,
    chunk_size: usize,
    expected_hashes: &[[u8; 32]],
) -> HashSet<u32> {
    let mut valid = HashSet::new();
    let Ok(meta) = fs::metadata(path) else {
        return valid;
    };
    if meta.len() != total_size {
        return valid;
    }
    let Ok(file) = File::open(path) else {
        return valid;
    };
    let file = Arc::new(file);
    let matched: Vec<u32> = expected_hashes
        .par_iter()
        .enumerate()
        .filter_map(|(idx, expected)| {
            let offset = (idx * chunk_size) as u64;
            let len = ((total_size - offset) as usize).min(chunk_size);
            let mut buf = vec![0u8; len];
            if file.read_exact_at(&mut buf, offset).is_ok() {
                let got = *blake3::hash(&buf).as_bytes();
                if &got == expected {
                    return Some(idx as u32);
                }
            }
            None
        })
        .collect();
    for idx in matched {
        valid.insert(idx);
    }
    valid
}

/// Server-side handler for `StreamKind::FileManifest`.
pub async fn handle_file_manifest(
    manifest: FileManifest,
    inbox_dir: &Path,
    transfers: &RxTransferMap,
) -> ManifestAck {
    let rel = match sanitize_rel_path(&manifest.rel_path) {
        Ok(p) => p,
        Err(e) => {
            return ManifestAck {
                ok: false,
                transfer_id: manifest.transfer_id,
                missing_chunks: Vec::new(),
                skipped_chunks: 0,
                error: Some(e.to_string()),
            };
        }
    };

    let final_path = inbox_dir.join(&rel);
    if let Some(parent) = final_path.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            return ManifestAck {
                ok: false,
                transfer_id: manifest.transfer_id,
                missing_chunks: Vec::new(),
                skipped_chunks: 0,
                error: Some(format!("mkdir failed: {e}")),
            };
        }
    }
    let part_path = final_path.with_file_name(format!(
        "{}.lanquic.{}.part",
        final_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file"),
        &manifest.transfer_id[..manifest.transfer_id.len().min(8)]
    ));

    let chunk_size = manifest.chunk_size as usize;
    let total_size = manifest.total_size;
    let chunk_hashes = manifest.chunk_hashes.clone();
    let final_clone = final_path.clone();
    let part_clone = part_path.clone();

    // Delta check against existing final file or prior partial file.
    let valid_existing = tokio::task::spawn_blocking(move || -> (Option<PathBuf>, HashSet<u32>) {
        if total_size == 0 || chunk_hashes.is_empty() {
            return (None, HashSet::new());
        }
        let from_part = check_existing_chunks(&part_clone, total_size, chunk_size, &chunk_hashes);
        if !from_part.is_empty() {
            return (Some(part_clone), from_part);
        }
        let from_final = check_existing_chunks(&final_clone, total_size, chunk_size, &chunk_hashes);
        if !from_final.is_empty() {
            return (Some(final_clone), from_final);
        }
        (None, HashSet::new())
    })
    .await
    .unwrap_or((None, HashSet::new()));

    let (seed_src, valid_set) = valid_existing;
    let part_file = match tokio::task::spawn_blocking({
        let part_path = part_path.clone();
        let valid_set = valid_set.clone();
        let chunk_hashes_len = manifest.chunk_hashes.len();
        move || -> Result<File> {
            // If every chunk is already valid in an existing file, copy only metadata/handle cleanly.
            if let Some(src) = seed_src {
                if src != part_path {
                    fs::copy(&src, &part_path)?;
                }
            }
            let f = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(&part_path)?;
            if valid_set.len() < chunk_hashes_len || total_size == 0 {
                f.set_len(total_size)?;
            }
            Ok(f)
        }
    })
    .await
    {
        Ok(Ok(f)) => Arc::new(f),
        Ok(Err(e)) => {
            return ManifestAck {
                ok: false,
                transfer_id: manifest.transfer_id,
                missing_chunks: Vec::new(),
                skipped_chunks: 0,
                error: Some(format!("failed to prepare part file: {e}")),
            };
        }
        Err(e) => {
            return ManifestAck {
                ok: false,
                transfer_id: manifest.transfer_id,
                missing_chunks: Vec::new(),
                skipped_chunks: 0,
                error: Some(format!("task failed: {e}")),
            };
        }
    };

    let mut missing = Vec::new();
    let mut remaining = HashSet::new();
    for idx in 0..(manifest.chunk_hashes.len() as u32) {
        if !valid_set.contains(&idx) {
            missing.push(idx);
            remaining.insert(idx);
        }
    }
    let skipped_chunks = valid_set.len() as u32;

    let rx = ActiveRxTransfer {
        transfer_id: manifest.transfer_id.clone(),
        file_name: manifest.file_name,
        final_path,
        part_path,
        file: part_file,
        total_size,
        chunk_size: manifest.chunk_size,
        file_blake3: manifest.file_blake3,
        chunk_hashes: manifest.chunk_hashes,
        skipped_chunks,
        remaining,
        bytes_received: AtomicU64::new(0),
        started: Instant::now(),
    };

    transfers
        .lock()
        .await
        .insert(manifest.transfer_id.clone(), Arc::new(Mutex::new(rx)));

    ManifestAck {
        ok: true,
        transfer_id: manifest.transfer_id,
        missing_chunks: missing,
        skipped_chunks,
        error: None,
    }
}

/// Server-side handler for `StreamKind::FileChunk`.
pub async fn handle_file_chunk(
    header: ChunkHeader,
    data: Vec<u8>,
    transfers: &RxTransferMap,
    events: &broadcast::Sender<NodeEvent>,
) -> ChunkAck {
    if data.len() as u32 != header.len {
        return ChunkAck {
            ok: false,
            chunk_idx: header.chunk_idx,
            error: Some("chunk length mismatch".into()),
        };
    }

    let rx_opt = transfers.lock().await.get(&header.transfer_id).cloned();
    let Some(rx_arc) = rx_opt else {
        return ChunkAck {
            ok: false,
            chunk_idx: header.chunk_idx,
            error: Some("unknown transfer_id".into()),
        };
    };

    let (file, expected_hash, file_name, total_size, started) = {
        let rx = rx_arc.lock().await;
        let idx = header.chunk_idx as usize;
        if idx >= rx.chunk_hashes.len() {
            return ChunkAck {
                ok: false,
                chunk_idx: header.chunk_idx,
                error: Some("chunk index out of bounds".into()),
            };
        }
        if rx.chunk_hashes[idx] != header.blake3 {
            return ChunkAck {
                ok: false,
                chunk_idx: header.chunk_idx,
                error: Some("chunk hash does not match manifest".into()),
            };
        }
        let expected_offset = (idx as u64) * (rx.chunk_size as u64);
        if header.offset != expected_offset {
            return ChunkAck {
                ok: false,
                chunk_idx: header.chunk_idx,
                error: Some("unexpected chunk offset".into()),
            };
        }
        (
            rx.file.clone(),
            rx.chunk_hashes[idx],
            rx.file_name.clone(),
            rx.total_size,
            rx.started,
        )
    };

    let write_res = tokio::task::spawn_blocking(move || -> Result<u64> {
        let got = *blake3::hash(&data).as_bytes();
        if got != expected_hash {
            bail!("chunk BLAKE3 verification failed");
        }
        file.write_all_at(&data, header.offset)?;
        Ok(data.len() as u64)
    })
    .await;

    let written = match write_res {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            return ChunkAck {
                ok: false,
                chunk_idx: header.chunk_idx,
                error: Some(e.to_string()),
            };
        }
        Err(e) => {
            return ChunkAck {
                ok: false,
                chunk_idx: header.chunk_idx,
                error: Some(e.to_string()),
            };
        }
    };

    let done = {
        let mut rx = rx_arc.lock().await;
        rx.remaining.remove(&header.chunk_idx);
        rx.bytes_received.fetch_add(written, Ordering::Relaxed) + written
    };
    let elapsed_s = started.elapsed().as_secs_f64().max(1e-6);
    let _ = events.send(NodeEvent::FileProgress {
        transfer_id: header.transfer_id,
        file_name,
        direction: "rx".into(),
        done_bytes: done.min(total_size),
        total_bytes: total_size,
        lanes: 0,
        mb_per_sec: (done as f64) / 1_000_000.0 / elapsed_s,
    });

    ChunkAck {
        ok: true,
        chunk_idx: header.chunk_idx,
        error: None,
    }
}

/// Server-side handler for `StreamKind::FileCommit`.
pub async fn handle_file_commit(
    commit: FileCommit,
    transfers: &RxTransferMap,
    events: &broadcast::Sender<NodeEvent>,
) -> CommitAck {
    let rx_opt = transfers.lock().await.remove(&commit.transfer_id);
    let Some(rx_arc) = rx_opt else {
        return CommitAck {
            ok: false,
            transfer_id: commit.transfer_id,
            saved_path: String::new(),
            bytes_received: 0,
            chunks_skipped: 0,
            file_blake3: [0u8; 32],
            error: Some("unknown transfer_id".into()),
        };
    };

    let rx = Arc::try_unwrap(rx_arc)
        .map(|m| m.into_inner())
        .unwrap_or_else(|_| unreachable!("commit holds sole remaining ref"));

    if !rx.remaining.is_empty() {
        return CommitAck {
            ok: false,
            transfer_id: commit.transfer_id,
            saved_path: String::new(),
            bytes_received: rx.bytes_received.load(Ordering::Relaxed),
            chunks_skipped: rx.skipped_chunks,
            file_blake3: [0u8; 32],
            error: Some(format!("{} chunks still missing", rx.remaining.len())),
        };
    }

    let part_path = rx.part_path.clone();
    let final_path = rx.final_path.clone();
    let expected_full = rx.file_blake3;
    let total_size = rx.total_size;
    let bytes_received = rx.bytes_received.load(Ordering::Relaxed);
    let skipped = rx.skipped_chunks;
    let total_chunks = rx.chunk_hashes.len() as u32;
    let elapsed_ms = rx.started.elapsed().as_secs_f64() * 1000.0;
    let file_name = rx.file_name.clone();
    let tid = rx.transfer_id.clone();

    let finalize_res = tokio::task::spawn_blocking(move || -> Result<()> {
        // Sync & rename atomically.
        rx.file.sync_data()?;
        drop(rx.file);
        if total_size > 0 && bytes_received > 0 {
            // Re-verify whole-file hash only when bytes arrived to guarantee integrity.
            let mut hasher = blake3::Hasher::new();
            let mut f = File::open(&part_path)?;
            let mut buf = vec![0u8; 4 * 1024 * 1024];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update_rayon(&buf[..n]);
            }
            let got = *hasher.finalize().as_bytes();
            if got != expected_full {
                bail!("full-file BLAKE3 mismatch after commit");
            }
        }
        fs::rename(&part_path, &final_path)?;
        Ok(())
    })
    .await;

    match finalize_res {
        Ok(Ok(())) => {
            let saved = rx.final_path.display().to_string();
            let _ = events.send(NodeEvent::FileCompleted {
                transfer_id: tid.clone(),
                file_name,
                direction: "rx".into(),
                total_bytes: total_size,
                chunks_skipped: skipped,
                total_chunks,
                elapsed_ms,
                saved_path: Some(saved.clone()),
                blake3_hex: hex::encode(expected_full),
            });
            CommitAck {
                ok: true,
                transfer_id: tid,
                saved_path: saved,
                bytes_received,
                chunks_skipped: skipped,
                file_blake3: expected_full,
                error: None,
            }
        }
        Ok(Err(e)) => CommitAck {
            ok: false,
            transfer_id: tid,
            saved_path: String::new(),
            bytes_received,
            chunks_skipped: skipped,
            file_blake3: [0u8; 32],
            error: Some(e.to_string()),
        },
        Err(e) => CommitAck {
            ok: false,
            transfer_id: tid,
            saved_path: String::new(),
            bytes_received,
            chunks_skipped: skipped,
            file_blake3: [0u8; 32],
            error: Some(e.to_string()),
        },
    }
}

/// Sends a single file across `lanes` parallel QUIC bidirectional streams on one connection.
pub async fn send_file_on_conn(
    conn: &quinn::Connection,
    identity: &Identity,
    alias: &str,
    token: &str,
    file_path: &Path,
    rel_path: &str,
    lanes: usize,
    progress_tx: Option<broadcast::Sender<NodeEvent>>,
) -> Result<TransferSummary> {
    send_file_on_conn_cancellable(
        conn,
        identity,
        alias,
        token,
        file_path,
        rel_path,
        lanes,
        progress_tx,
        None,
    )
    .await
}

/// Sends a single file across `lanes` parallel QUIC bidirectional streams, stopping cleanly if `cancel` is set.
#[allow(clippy::too_many_arguments)]
pub async fn send_file_on_conn_cancellable(
    conn: &quinn::Connection,
    identity: &Identity,
    alias: &str,
    token: &str,
    file_path: &Path,
    rel_path: &str,
    lanes: usize,
    progress_tx: Option<broadcast::Sender<NodeEvent>>,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<TransferSummary> {
    if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
        bail!("transfer cancelled");
    }
    let lanes = lanes.clamp(1, 32);
    let server_cert = peer_cert_der(conn)?;
    let file_name = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow!("invalid file name"))?
        .to_string();

    let t_start = Instant::now();
    let p_clone = file_path.to_path_buf();
    let (total_size, file_blake3, chunk_hashes) =
        tokio::task::spawn_blocking(move || hash_file_chunks(&p_clone, CHUNK_SIZE)).await??;
    let total_chunks = chunk_hashes.len() as u32;

    let transfer_id = format!(
        "{}-{:08x}",
        &hex::encode(&file_blake3[..6]),
        (t_start.elapsed().as_nanos() as u32) ^ (std::process::id())
    );

    // 1. Send manifest on control stream.
    let auth_mac = compute_auth_mac(token, &identity.cert_der, &server_cert, "manifest");
    let manifest = FileManifest {
        auth_mac,
        transfer_id: transfer_id.clone(),
        sender_alias: alias.to_string(),
        file_name: file_name.clone(),
        rel_path: rel_path.to_string(),
        total_size,
        chunk_size: CHUNK_SIZE as u32,
        file_blake3,
        chunk_hashes: chunk_hashes.clone(),
    };
    let (mut m_send, mut m_recv) = conn.open_bi().await?;
    let _ = m_send.set_priority(10);
    m_send.write_all(&[StreamKind::FileManifest as u8]).await?;
    write_frame(&mut m_send, &manifest).await?;
    m_send.finish()?;
    let m_ack: ManifestAck = read_frame(&mut m_recv).await?;
    if !m_ack.ok {
        bail!(
            "manifest rejected: {}",
            m_ack.error.unwrap_or_else(|| "unknown".into())
        );
    }

    let missing = m_ack.missing_chunks;
    let skipped_chunks = m_ack.skipped_chunks;
    let bytes_sent = Arc::new(AtomicU64::new(0));
    let next_idx = Arc::new(AtomicUsize::new(0));
    let missing = Arc::new(missing);
    let chunk_hashes = Arc::new(chunk_hashes);
    let src_file = Arc::new(File::open(file_path)?);
    let chunk_mac = compute_auth_mac(token, &identity.cert_der, &server_cert, "chunk");

    // 2. Parallel worker lanes over independent QUIC bidi streams.
    let actual_lanes = lanes.min(missing.len().max(1));
    let mut handles = Vec::with_capacity(actual_lanes);
    for _ in 0..actual_lanes {
        let conn = conn.clone();
        let tid = transfer_id.clone();
        let fname = file_name.clone();
        let missing = missing.clone();
        let chunk_hashes = chunk_hashes.clone();
        let next_idx = next_idx.clone();
        let src_file = src_file.clone();
        let bytes_sent = bytes_sent.clone();
        let p_tx = progress_tx.clone();
        let cancel_w = cancel.clone();
        handles.push(tokio::spawn(async move {
            loop {
                if cancel_w.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
                    bail!("transfer cancelled");
                }
                let pos = next_idx.fetch_add(1, Ordering::Relaxed);
                if pos >= missing.len() {
                    break;
                }
                let chunk_idx = missing[pos];
                let offset = (chunk_idx as u64) * (CHUNK_SIZE as u64);
                let len = ((total_size - offset) as usize).min(CHUNK_SIZE);
                let f = src_file.clone();
                let data = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                    let mut buf = vec![0u8; len];
                    f.read_exact_at(&mut buf, offset)?;
                    Ok(buf)
                })
                .await??;

                let header = ChunkHeader {
                    auth_mac: chunk_mac,
                    transfer_id: tid.clone(),
                    chunk_idx,
                    offset,
                    len: len as u32,
                    blake3: chunk_hashes[chunk_idx as usize],
                };
                let (mut s, mut r) = conn.open_bi().await?;
                let _ = s.set_priority(-10);
                s.write_all(&[StreamKind::FileChunk as u8]).await?;
                write_frame(&mut s, &header).await?;
                write_bytes_blob(&mut s, &data).await?;
                s.finish()?;

                let ack: ChunkAck = read_frame(&mut r).await?;
                if !ack.ok {
                    bail!(
                        "chunk {chunk_idx} rejected: {}",
                        ack.error.unwrap_or_else(|| "unknown".into())
                    );
                }

                let done = bytes_sent.fetch_add(len as u64, Ordering::Relaxed) + (len as u64);
                if let Some(tx) = &p_tx {
                    let dt = t_start.elapsed().as_secs_f64().max(1e-6);
                    let _ = tx.send(NodeEvent::FileProgress {
                        transfer_id: tid.clone(),
                        file_name: fname.clone(),
                        direction: "tx".into(),
                        done_bytes: done.min(total_size),
                        total_bytes: total_size,
                        lanes: actual_lanes,
                        mb_per_sec: (done as f64) / 1_000_000.0 / dt,
                    });
                }
            }
            Result::<()>::Ok(())
        }));
    }

    for h in handles {
        h.await??;
    }

    // 3. Commit transfer.
    if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
        bail!("transfer cancelled");
    }
    let commit_mac = compute_auth_mac(token, &identity.cert_der, &server_cert, "commit");
    let commit = FileCommit {
        auth_mac: commit_mac,
        transfer_id: transfer_id.clone(),
    };
    let (mut c_send, mut c_recv) = conn.open_bi().await?;
    let _ = c_send.set_priority(10);
    c_send.write_all(&[StreamKind::FileCommit as u8]).await?;
    write_frame(&mut c_send, &commit).await?;
    c_send.finish()?;
    let c_ack: CommitAck = read_frame(&mut c_recv).await?;
    if !c_ack.ok {
        bail!(
            "commit rejected: {}",
            c_ack.error.unwrap_or_else(|| "unknown".into())
        );
    }

    let elapsed = t_start.elapsed();
    let elapsed_s = elapsed.as_secs_f64().max(1e-6);
    let elapsed_ms = elapsed_s * 1000.0;
    let total_bytes_sent = bytes_sent.load(Ordering::Relaxed);
    let mb_per_sec = (total_size as f64) / 1_000_000.0 / elapsed_s;
    let mib_per_sec = (total_size as f64) / (1024.0 * 1024.0) / elapsed_s;
    let blake3_hex = hex::encode(file_blake3);

    if let Some(tx) = &progress_tx {
        let _ = tx.send(NodeEvent::FileCompleted {
            transfer_id: transfer_id.clone(),
            file_name: file_name.clone(),
            direction: "tx".into(),
            total_bytes: total_size,
            chunks_skipped: skipped_chunks,
            total_chunks,
            elapsed_ms,
            saved_path: Some(c_ack.saved_path.clone()),
            blake3_hex: blake3_hex.clone(),
        });
    }

    Ok(TransferSummary {
        transfer_id,
        file_name,
        total_bytes: total_size,
        bytes_sent: total_bytes_sent,
        total_chunks,
        chunks_skipped: skipped_chunks,
        lanes: actual_lanes,
        elapsed_ms,
        mb_per_sec,
        mib_per_sec,
        blake3_hex,
        saved_path: c_ack.saved_path,
    })
}

/// Recursively collects `(absolute_path, relative_path)` pairs for a file or directory.
pub fn collect_send_entries(root: &Path) -> Result<Vec<(PathBuf, String)>> {
    if root.is_file() {
        let name = root
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow!("invalid file name"))?;
        return Ok(vec![(root.to_path_buf(), name.to_string())]);
    }
    if !root.is_dir() {
        bail!("path does not exist: {}", root.display());
    }
    let root_name = root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("folder");
    let mut out = Vec::new();
    walk_dir(root, root, root_name, &mut out)?;
    out.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(out)
}

fn walk_dir(base: &Path, dir: &Path, root_name: &str, out: &mut Vec<(PathBuf, String)>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            walk_dir(base, &p, root_name, out)?;
        } else if p.is_file() {
            let rel = p.strip_prefix(base)?;
            let rel_str = format!("{root_name}/{}", rel.to_string_lossy().replace('\\', "/"));
            out.push((p, rel_str));
        }
    }
    Ok(())
}

pub fn format_duration_ms(d: Duration) -> String {
    format!("{:.2} ms", d.as_secs_f64() * 1000.0)
}
