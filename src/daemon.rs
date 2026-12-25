use crate::crypto::{
    build_client_config, build_server_config, compute_auth_mac, peer_cert_der, verify_auth_mac,
    Identity,
};
use crate::discovery::{now_ms, run_discovery_loop, PeerEntry, PeerTable};
use crate::lan_guard::{ensure_lan_addr, ensure_lan_peer_ip};
use crate::protocol::{
    now_ns, read_bytes_blob, read_frame, write_frame, MessageAck, MessageFrame, MessageKind,
    NodeEvent, PingRequest, PingResponse, StreamKind,
};
use crate::transfer::{
    collect_send_entries, handle_file_chunk, handle_file_commit, handle_file_manifest,
    send_file_on_conn, send_file_on_conn_cancellable, RxTransferMap, TransferSummary,
};
use std::sync::atomic::{AtomicBool, Ordering};
use anyhow::{anyhow, bail, Result};
use quinn::Endpoint;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{broadcast, Mutex};

#[derive(Clone)]
pub struct NodeConfig {
    pub bind_addr: SocketAddr,
    pub alias: String,
    pub token: String,
    pub inbox_dir: PathBuf,
    pub identity: Identity,
    pub enable_discovery: bool,
}

#[derive(Clone)]
pub struct LanNode {
    pub cfg: NodeConfig,
    pub endpoint: Endpoint,
    pub local_addr: SocketAddr,
    pub peers: PeerTable,
    pub events: broadcast::Sender<NodeEvent>,
    client_conns: Arc<Mutex<HashMap<SocketAddr, quinn::Connection>>>,
    rx_transfers: RxTransferMap,
}

impl LanNode {
    pub async fn start(cfg: NodeConfig) -> Result<Self> {
        ensure_lan_addr(cfg.bind_addr)?;
        fs::create_dir_all(&cfg.inbox_dir)?;

        let server_cfg = build_server_config(&cfg.identity)?;
        let client_cfg = build_client_config(&cfg.identity)?;
        let mut endpoint = Endpoint::server(server_cfg, cfg.bind_addr)?;
        endpoint.set_default_client_config(client_cfg);
        let local_addr = endpoint.local_addr()?;

        let (events, _) = broadcast::channel(512);
        let peers = PeerTable::new();
        let node = Self {
            cfg,
            endpoint,
            local_addr,
            peers,
            events,
            client_conns: Arc::new(Mutex::new(HashMap::new())),
            rx_transfers: Arc::new(Mutex::new(HashMap::new())),
        };

        // Background accept loop.
        let accept_node = node.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accept_node.endpoint.accept().await {
                let remote = incoming.remote_address();
                if ensure_lan_peer_ip(remote.ip()).is_err() {
                    incoming.refuse();
                    continue;
                }
                let node_c = accept_node.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        node_c.handle_connection(conn).await;
                    }
                });
            }
        });

        // Background LAN discovery.
        if node.cfg.enable_discovery {
            tokio::spawn(run_discovery_loop(
                node.cfg.alias.clone(),
                node.cfg.identity.device_id.clone(),
                node.local_addr.port(),
                node.cfg.token.clone(),
                node.peers.clone(),
            ));
        }

        // Background JSONL loggers: keep human chat/files in messages.jsonl and
        // structured agent traffic in a dedicated agent_bus.jsonl stream.
        let inbox_path = node.cfg.inbox_dir.join("messages.jsonl");
        let agent_bus_path = node.cfg.inbox_dir.join("agent_bus.jsonl");
        let mut rx_ev = node.events.subscribe();
        tokio::spawn(async move {
            loop {
                match rx_ev.recv().await {
                    Ok(
                        ev @ NodeEvent::MessageReceived {
                            kind: MessageKind::AgentJson,
                            ..
                        },
                    ) => {
                        if let Ok(line) = serde_json::to_string(&ev) {
                            if let Ok(mut f) = OpenOptions::new()
                                .create(true)
                                .append(true)
                                .open(&agent_bus_path)
                            {
                                let _ = writeln!(f, "{line}");
                            }
                        }
                    }
                    Ok(ev @ NodeEvent::MessageReceived { .. })
                    | Ok(ev @ NodeEvent::FileCompleted { direction: _, .. }) => {
                        if let Ok(line) = serde_json::to_string(&ev) {
                            if let Ok(mut f) = OpenOptions::new()
                                .create(true)
                                .append(true)
                                .open(&inbox_path)
                            {
                                let _ = writeln!(f, "{line}");
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        Ok(node)
    }

    async fn handle_connection(self, conn: quinn::Connection) {
        let client_cert = match peer_cert_der(&conn) {
            Ok(c) => c,
            Err(_) => {
                conn.close(1u32.into(), b"missing client cert");
                return;
            }
        };
        let server_cert = self.cfg.identity.cert_der.clone();

        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let node = self.clone();
            let c_cert = client_cert.clone();
            let s_cert = server_cert.clone();
            tokio::spawn(async move {
                let mut kind_buf = [0u8; 1];
                if recv.read_exact(&mut kind_buf).await.is_err() {
                    return;
                }
                let Ok(kind) = StreamKind::from_byte(kind_buf[0]) else {
                    return;
                };
                match kind {
                    StreamKind::Ping => {
                        let _ = send.set_priority(100);
                        if let Ok(req) = read_frame::<PingRequest>(&mut recv).await {
                            let ok = verify_auth_mac(
                                &node.cfg.token,
                                &c_cert,
                                &s_cert,
                                "ping",
                                &req.auth_mac,
                            );
                            let resp = PingResponse {
                                ok,
                                server_ns: now_ns(),
                                server_alias: node.cfg.alias.clone(),
                                server_device_id: node.cfg.identity.device_id.clone(),
                                error: if ok {
                                    None
                                } else {
                                    Some("invalid pairing token".into())
                                },
                            };
                            let _ = write_frame(&mut send, &resp).await;
                            let _ = send.finish();
                        }
                    }
                    StreamKind::Message => {
                        let _ = send.set_priority(100);
                        if let Ok(msg) = read_frame::<MessageFrame>(&mut recv).await {
                            let ok = verify_auth_mac(
                                &node.cfg.token,
                                &c_cert,
                                &s_cert,
                                "message",
                                &msg.auth_mac,
                            );
                            if ok {
                                let _ = node.events.send(NodeEvent::MessageReceived {
                                    msg_id: msg.msg_id.clone(),
                                    from_alias: msg.sender_alias,
                                    from_id: msg.sender_id,
                                    kind: msg.kind,
                                    payload: msg.payload,
                                    ts_ms: now_ms(),
                                });
                            }
                            let ack = MessageAck {
                                ok,
                                msg_id: msg.msg_id,
                                received_ns: now_ns(),
                                error: if ok {
                                    None
                                } else {
                                    Some("invalid pairing token".into())
                                },
                            };
                            let _ = write_frame(&mut send, &ack).await;
                            let _ = send.finish();
                        }
                    }
                    StreamKind::FileManifest => {
                        if let Ok(manifest) = read_frame::<crate::protocol::FileManifest>(&mut recv).await {
                            let ok = verify_auth_mac(
                                &node.cfg.token,
                                &c_cert,
                                &s_cert,
                                "manifest",
                                &manifest.auth_mac,
                            );
                            let ack = if ok {
                                handle_file_manifest(
                                    manifest,
                                    &node.cfg.inbox_dir,
                                    &node.rx_transfers,
                                )
                                .await
                            } else {
                                crate::protocol::ManifestAck {
                                    ok: false,
                                    transfer_id: manifest.transfer_id,
                                    missing_chunks: Vec::new(),
                                    skipped_chunks: 0,
                                    error: Some("invalid pairing token".into()),
                                }
                            };
                            let _ = write_frame(&mut send, &ack).await;
                            let _ = send.finish();
                        }
                    }
                    StreamKind::FileChunk => {
                        if let Ok(header) = read_frame::<crate::protocol::ChunkHeader>(&mut recv).await {
                            let ok = verify_auth_mac(
                                &node.cfg.token,
                                &c_cert,
                                &s_cert,
                                "chunk",
                                &header.auth_mac,
                            );
                            let ack = if ok {
                                match read_bytes_blob(&mut recv).await {
                                    Ok(data) => {
                                        handle_file_chunk(
                                            header,
                                            data,
                                            &node.rx_transfers,
                                            &node.events,
                                        )
                                        .await
                                    }
                                    Err(e) => crate::protocol::ChunkAck {
                                        ok: false,
                                        chunk_idx: header.chunk_idx,
                                        error: Some(e.to_string()),
                                    },
                                }
                            } else {
                                crate::protocol::ChunkAck {
                                    ok: false,
                                    chunk_idx: header.chunk_idx,
                                    error: Some("invalid pairing token".into()),
                                }
                            };
                            let _ = write_frame(&mut send, &ack).await;
                            let _ = send.finish();
                        }
                    }
                    StreamKind::FileCommit => {
                        if let Ok(commit) = read_frame::<crate::protocol::FileCommit>(&mut recv).await {
                            let ok = verify_auth_mac(
                                &node.cfg.token,
                                &c_cert,
                                &s_cert,
                                "commit",
                                &commit.auth_mac,
                            );
                            let ack = if ok {
                                handle_file_commit(commit, &node.rx_transfers, &node.events).await
                            } else {
                                crate::protocol::CommitAck {
                                    ok: false,
                                    transfer_id: commit.transfer_id,
                                    saved_path: String::new(),
                                    bytes_received: 0,
                                    chunks_skipped: 0,
                                    file_blake3: [0u8; 32],
                                    error: Some("invalid pairing token".into()),
                                }
                            };
                            let _ = write_frame(&mut send, &ack).await;
                            let _ = send.finish();
                        }
                    }
                    StreamKind::Capabilities => {
                        let _ = send.set_priority(80);
                        if let Ok(req) = read_frame::<crate::protocol::CapRequest>(&mut recv).await {
                            let ok = verify_auth_mac(
                                &node.cfg.token,
                                &c_cert,
                                &s_cert,
                                "caps",
                                &req.auth_mac,
                            );
                            let resp = if ok {
                                let caps = crate::agent::collect_local_capabilities(
                                    &node.cfg.alias,
                                    &node.cfg.inbox_dir,
                                );
                                crate::protocol::CapResponse {
                                    ok: true,
                                    caps_json: serde_json::to_string(&caps).unwrap_or_default(),
                                    error: None,
                                }
                            } else {
                                crate::protocol::CapResponse {
                                    ok: false,
                                    caps_json: String::new(),
                                    error: Some("invalid pairing token".into()),
                                }
                            };
                            let _ = write_frame(&mut send, &resp).await;
                            let _ = send.finish();
                        }
                    }
                }
            });
        }
    }

    pub async fn connect(&self, addr: SocketAddr) -> Result<quinn::Connection> {
        ensure_lan_peer_ip(addr.ip())?;
        {
            let map = self.client_conns.lock().await;
            if let Some(existing) = map.get(&addr) {
                if existing.close_reason().is_none() {
                    return Ok(existing.clone());
                }
            }
        }
        let conn = self.endpoint.connect(addr, "lanquic")?.await?;
        let mut map = self.client_conns.lock().await;
        map.insert(addr, conn.clone());
        Ok(conn)
    }

    pub async fn ping(&self, addr: SocketAddr, seq: u32) -> Result<(Duration, PingResponse)> {
        let conn = self.connect(addr).await?;
        let server_cert = peer_cert_der(&conn)?;
        let mac = compute_auth_mac(&self.cfg.token, &self.cfg.identity.cert_der, &server_cert, "ping");
        let req = PingRequest {
            auth_mac: mac,
            client_ns: now_ns(),
            seq,
        };
        let t0 = Instant::now();
        let (mut send, mut recv) = conn.open_bi().await?;
        let _ = send.set_priority(100);
        send.write_all(&[StreamKind::Ping as u8]).await?;
        write_frame(&mut send, &req).await?;
        send.finish()?;
        let resp: PingResponse = read_frame(&mut recv).await?;
        let rtt = t0.elapsed();
        if !resp.ok {
            bail!(
                "ping rejected: {}",
                resp.error.unwrap_or_else(|| "unauthorized".into())
            );
        }
        Ok((rtt, resp))
    }

    pub async fn send_message(
        &self,
        addr: SocketAddr,
        kind: MessageKind,
        payload: String,
    ) -> Result<(Duration, MessageAck)> {
        let conn = self.connect(addr).await?;
        let server_cert = peer_cert_der(&conn)?;
        let mac = compute_auth_mac(
            &self.cfg.token,
            &self.cfg.identity.cert_der,
            &server_cert,
            "message",
        );
        let msg_id = format!("{}-{:x}", self.cfg.identity.device_id, now_ns());
        let frame = MessageFrame {
            auth_mac: mac,
            msg_id,
            sender_alias: self.cfg.alias.clone(),
            sender_id: self.cfg.identity.device_id.clone(),
            kind,
            payload,
            sent_ns: now_ns(),
        };
        let t0 = Instant::now();
        let (mut send, mut recv) = conn.open_bi().await?;
        let prio = match kind {
            MessageKind::Chat => 100,
            MessageKind::AgentJson => 90,
        };
        let _ = send.set_priority(prio);
        send.write_all(&[StreamKind::Message as u8]).await?;
        write_frame(&mut send, &frame).await?;
        send.finish()?;
        let ack: MessageAck = read_frame(&mut recv).await?;
        let rtt = t0.elapsed();
        if !ack.ok {
            bail!(
                "message rejected: {}",
                ack.error.unwrap_or_else(|| "unauthorized".into())
            );
        }
        Ok((rtt, ack))
    }

    pub async fn send_path(
        &self,
        addr: SocketAddr,
        path: &Path,
        lanes: usize,
    ) -> Result<Vec<TransferSummary>> {
        let conn = self.connect(addr).await?;
        let entries = collect_send_entries(path)?;
        let mut summaries = Vec::with_capacity(entries.len());
        for (abs_path, rel_path) in entries {
            let s = send_file_on_conn(
                &conn,
                &self.cfg.identity,
                &self.cfg.alias,
                &self.cfg.token,
                &abs_path,
                &rel_path,
                lanes,
                Some(self.events.clone()),
            )
            .await?;
            summaries.push(s);
        }
        Ok(summaries)
    }

    pub async fn send_path_cancellable(
        &self,
        addr: SocketAddr,
        path: &Path,
        lanes: usize,
        cancel: Arc<AtomicBool>,
    ) -> Result<Vec<TransferSummary>> {
        if cancel.load(Ordering::Relaxed) {
            bail!("transfer cancelled");
        }
        let conn = self.connect(addr).await?;
        let entries = collect_send_entries(path)?;
        let mut summaries = Vec::with_capacity(entries.len());
        for (abs_path, rel_path) in entries {
            if cancel.load(Ordering::Relaxed) {
                bail!("transfer cancelled");
            }
            let s = send_file_on_conn_cancellable(
                &conn,
                &self.cfg.identity,
                &self.cfg.alias,
                &self.cfg.token,
                &abs_path,
                &rel_path,
                lanes,
                Some(self.events.clone()),
                Some(cancel.clone()),
            )
            .await?;
            summaries.push(s);
        }
        Ok(summaries)
    }

    pub async fn query_capabilities(
        &self,
        addr: SocketAddr,
    ) -> Result<crate::agent::PeerCapabilities> {
        let conn = self.connect(addr).await?;
        let server_cert = peer_cert_der(&conn)?;
        let mac = compute_auth_mac(&self.cfg.token, &self.cfg.identity.cert_der, &server_cert, "caps");
        let req = crate::protocol::CapRequest { auth_mac: mac };
        let (mut send, mut recv) = conn.open_bi().await?;
        let _ = send.set_priority(80);
        send.write_all(&[StreamKind::Capabilities as u8]).await?;
        write_frame(&mut send, &req).await?;
        send.finish()?;
        let resp: crate::protocol::CapResponse = read_frame(&mut recv).await?;
        if !resp.ok {
            bail!(
                "capabilities rejected: {}",
                resp.error.unwrap_or_else(|| "unauthorized".into())
            );
        }
        let caps: crate::agent::PeerCapabilities = serde_json::from_str(&resp.caps_json)?;
        Ok(caps)
    }

    pub fn shutdown(&self) {
        self.endpoint.close(0u32.into(), b"shutdown");
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ControlRequest {
    Peers,
    Status,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub alias: String,
    pub device_id: String,
    pub local_addr: String,
    pub inbox_dir: String,
    pub peers: Vec<PeerEntry>,
}

pub fn default_socket_path() -> PathBuf {
    let uid = std::env::var("UID").unwrap_or_else(|_| "user".into());
    PathBuf::from(format!("/tmp/lanquic-{uid}.sock"))
}

pub async fn run_control_socket(node: LanNode, sock_path: PathBuf) -> Result<()> {
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
    }

    loop {
        let (stream, _) = listener.accept().await?;
        let node = node.clone();
        tokio::spawn(async move {
            let (reader, mut writer) = stream.into_split();
            let mut line = String::new();
            let mut br = BufReader::new(reader);
            if br.read_line(&mut line).await.is_err() {
                return;
            }
            let Ok(req) = serde_json::from_str::<ControlRequest>(line.trim()) else {
                return;
            };
            let json = match req {
                ControlRequest::Peers => {
                    let peers = node.peers.list_active(Duration::from_secs(10)).await;
                    serde_json::to_string(&peers).unwrap_or_else(|_| "[]".into())
                }
                ControlRequest::Status => {
                    let status = DaemonStatus {
                        alias: node.cfg.alias.clone(),
                        device_id: node.cfg.identity.device_id.clone(),
                        local_addr: node.local_addr.to_string(),
                        inbox_dir: node.cfg.inbox_dir.display().to_string(),
                        peers: node.peers.list_active(Duration::from_secs(10)).await,
                    };
                    serde_json::to_string(&status).unwrap_or_else(|_| "{}".into())
                }
            };
            let _ = writer.write_all(json.as_bytes()).await;
            let _ = writer.write_all(b"\n").await;
        });
    }
}

pub async fn query_daemon_peers(sock_path: &Path) -> Result<Vec<PeerEntry>> {
    use tokio::net::UnixStream;
    let stream = UnixStream::connect(sock_path)
        .await
        .map_err(|e| anyhow!("daemon socket unavailable: {e}"))?;
    let (reader, mut writer) = stream.into_split();
    let req = serde_json::to_string(&ControlRequest::Peers)?;
    writer.write_all(req.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    let mut line = String::new();
    let mut br = BufReader::new(reader);
    br.read_line(&mut line).await?;
    let peers: Vec<PeerEntry> = serde_json::from_str(line.trim())?;
    Ok(peers)
}

pub async fn query_daemon_status(sock_path: &Path) -> Result<DaemonStatus> {
    use tokio::net::UnixStream;
    let stream = UnixStream::connect(sock_path)
        .await
        .map_err(|e| anyhow!("daemon socket unavailable: {e}"))?;
    let (reader, mut writer) = stream.into_split();
    let req = serde_json::to_string(&ControlRequest::Status)?;
    writer.write_all(req.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    let mut line = String::new();
    let mut br = BufReader::new(reader);
    br.read_line(&mut line).await?;
    let status: DaemonStatus = serde_json::from_str(line.trim())?;
    Ok(status)
}
