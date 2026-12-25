use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};

pub const DEFAULT_QUIC_PORT: u16 = 53318;
pub const CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4 MiB
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024; // 16 MiB cap

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamKind {
    Ping = 1,
    Message = 2,
    FileManifest = 3,
    FileChunk = 4,
    FileCommit = 5,
    Capabilities = 6,
}

impl StreamKind {
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            1 => Ok(Self::Ping),
            2 => Ok(Self::Message),
            3 => Ok(Self::FileManifest),
            4 => Ok(Self::FileChunk),
            5 => Ok(Self::FileCommit),
            6 => Ok(Self::Capabilities),
            _ => bail!("unknown stream kind byte: {b}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapRequest {
    pub auth_mac: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapResponse {
    pub ok: bool,
    pub caps_json: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingRequest {
    pub auth_mac: [u8; 32],
    pub client_ns: u64,
    pub seq: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingResponse {
    pub ok: bool,
    pub server_ns: u64,
    pub server_alias: String,
    pub server_device_id: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageKind {
    Chat,
    AgentJson,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageFrame {
    pub auth_mac: [u8; 32],
    pub msg_id: String,
    pub sender_alias: String,
    pub sender_id: String,
    pub kind: MessageKind,
    pub payload: String,
    pub sent_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageAck {
    pub ok: bool,
    pub msg_id: String,
    pub received_ns: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileManifest {
    pub auth_mac: [u8; 32],
    pub transfer_id: String,
    pub sender_alias: String,
    pub file_name: String,
    pub rel_path: String,
    pub total_size: u64,
    pub chunk_size: u32,
    pub file_blake3: [u8; 32],
    pub chunk_hashes: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestAck {
    pub ok: bool,
    pub transfer_id: String,
    pub missing_chunks: Vec<u32>,
    pub skipped_chunks: u32,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkHeader {
    pub auth_mac: [u8; 32],
    pub transfer_id: String,
    pub chunk_idx: u32,
    pub offset: u64,
    pub len: u32,
    pub blake3: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkAck {
    pub ok: bool,
    pub chunk_idx: u32,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileCommit {
    pub auth_mac: [u8; 32],
    pub transfer_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitAck {
    pub ok: bool,
    pub transfer_id: String,
    pub saved_path: String,
    pub bytes_received: u64,
    pub chunks_skipped: u32,
    pub file_blake3: [u8; 32],
    pub error: Option<String>,
}

/// Event appended to inbox messages.jsonl and broadcast to the live TUI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NodeEvent {
    MessageReceived {
        msg_id: String,
        from_alias: String,
        from_id: String,
        kind: MessageKind,
        payload: String,
        ts_ms: u64,
    },
    FileProgress {
        transfer_id: String,
        file_name: String,
        direction: String, // "tx" or "rx"
        done_bytes: u64,
        total_bytes: u64,
        lanes: usize,
        mb_per_sec: f64,
    },
    FileCompleted {
        transfer_id: String,
        file_name: String,
        direction: String,
        total_bytes: u64,
        chunks_skipped: u32,
        total_chunks: u32,
        elapsed_ms: f64,
        saved_path: Option<String>,
        blake3_hex: String,
    },
    System {
        text: String,
    },
}

pub async fn write_frame<T: Serialize>(send: &mut quinn::SendStream, value: &T) -> Result<()> {
    let payload = bincode::serialize(value)?;
    if payload.len() > MAX_FRAME_BYTES {
        bail!("frame too large: {} bytes", payload.len());
    }
    let len = (payload.len() as u32).to_le_bytes();
    send.write_all(&len).await?;
    send.write_all(&payload).await?;
    Ok(())
}

pub async fn read_frame<T: for<'de> Deserialize<'de>>(recv: &mut quinn::RecvStream) -> Result<T> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        bail!("incoming frame exceeds limit: {len} bytes");
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await?;
    let val = bincode::deserialize(&buf).map_err(|e| anyhow!("bincode decode error: {e}"))?;
    Ok(val)
}

pub async fn write_bytes_blob(send: &mut quinn::SendStream, data: &[u8]) -> Result<()> {
    let len = (data.len() as u32).to_le_bytes();
    send.write_all(&len).await?;
    send.write_all(data).await?;
    Ok(())
}

pub async fn read_bytes_blob(recv: &mut quinn::RecvStream) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        bail!("blob exceeds limit: {len} bytes");
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await?;
    Ok(buf)
}

pub fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

pub fn sanitize_rel_path(raw: &str) -> Result<std::path::PathBuf> {
    use std::path::{Component, Path, PathBuf};
    let p = Path::new(raw);
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(s) => clean.push(s),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("unsafe path component in transfer rel_path: {raw}");
            }
        }
    }
    if clean.as_os_str().is_empty() {
        bail!("empty sanitized path from: {raw}");
    }
    Ok(clean)
}
