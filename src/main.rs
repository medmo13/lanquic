use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use lanquic::agent::{AgentEnvelope, AgentMsgType, HandoffFile};
use lanquic::bench::{run_bench, summarize_latency};
use lanquic::crypto::{default_config_dir, Identity};
use lanquic::daemon::{
    default_socket_path, query_daemon_peers, query_daemon_status, run_control_socket, LanNode,
    NodeConfig,
};
use lanquic::discovery::scan_once;
use lanquic::lan_guard::detect_primary_lan_ipv4;
use lanquic::protocol::{MessageKind, NodeEvent, DEFAULT_QUIC_PORT};
use lanquic::tui::run_tui;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command as SysCommand;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "lanquic",
    about = "Zero-internet Wi-Fi/LAN peer-to-peer chat, agent messaging & parallel QUIC+BLAKE3 file transfer"
)]
struct Cli {
    /// Output strict machine-readable JSON for AI agents and scripts
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run background QUIC + discovery + Unix control socket daemon
    Daemon {
        #[arg(long, default_value = "0.0.0.0:53318")]
        bind: SocketAddr,
        #[arg(long, default_value_t = default_alias())]
        alias: String,
        #[arg(long, default_value = "lanquic-wifi")]
        token: String,
        #[arg(long)]
        inbox: Option<PathBuf>,
        #[arg(long)]
        sock: Option<PathBuf>,
        #[arg(long)]
        no_discovery: bool,
    },
    /// Launch the standalone native desktop application (lanquic-app)
    Gui {
        #[arg(long, default_value_t = default_alias())]
        alias: String,
        #[arg(long, default_value = "lanquic-wifi")]
        token: String,
        #[arg(long)]
        inbox: Option<PathBuf>,
    },
    /// Inspect local daemon status, endpoints, and discovered peers
    Status {
        #[arg(long)]
        sock: Option<PathBuf>,
    },
    /// Read or live-tail received chat messages, agent JSON events, and file completions
    Inbox {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        follow: bool,
        #[arg(long)]
        inbox: Option<PathBuf>,
    },
    /// Discover active lanquic peers on the local Wi-Fi/LAN
    Peers {
        #[arg(long, default_value_t = 1600)]
        timeout_ms: u64,
        #[arg(long, default_value = "lanquic-wifi")]
        token: String,
        #[arg(long)]
        sock: Option<PathBuf>,
    },
    /// Measure mTLS QUIC round-trip latency to a LAN peer (IP, IP:PORT, or alias)
    Ping {
        target: String,
        #[arg(long, default_value_t = 20)]
        count: u32,
        #[arg(long, default_value = "lanquic-wifi")]
        token: String,
    },
    /// Send a priority chat or agent JSON message over QUIC (accepts IP, IP:PORT, or alias)
    Msg {
        target: String,
        text: String,
        /// Tag payload as MessageKind::AgentJson for structured agent-to-agent messages
        #[arg(long)]
        agent_json: bool,
        #[arg(long, default_value = "lanquic-wifi")]
        token: String,
        #[arg(long, default_value_t = default_alias())]
        alias: String,
    },
    /// Send a file or directory over N parallel QUIC streams with BLAKE3 delta verification
    Send {
        target: String,
        path: PathBuf,
        #[arg(long, default_value_t = 2)]
        lanes: usize,
        #[arg(long, default_value = "lanquic-wifi")]
        token: String,
        #[arg(long, default_value_t = default_alias())]
        alias: String,
    },
    /// Structured agent-to-agent coordination bus (isolated from human chat)
    Agent {
        #[command(subcommand)]
        cmd: AgentCmd,
    },
    /// Open full-screen interactive ratatui terminal chat & parallel file transfer UI
    Tui {
        #[arg(long, default_value = "0.0.0.0:53318")]
        bind: SocketAddr,
        #[arg(long, default_value_t = default_alias())]
        alias: String,
        #[arg(long, default_value = "lanquic-wifi")]
        token: String,
        #[arg(long)]
        inbox: Option<PathBuf>,
        #[arg(long)]
        peer: Option<String>,
    },
    /// Run parallel throughput, concurrent loaded chat RTT, and delta re-send benchmarks
    Bench {
        target: String,
        #[arg(long, default_value_t = 64)]
        size_mib: u64,
        #[arg(long, default_value = "1,2,4,8")]
        lanes: String,
        #[arg(long, default_value = "lanquic-wifi")]
        token: String,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Install or remove a systemd --user unit so lanquic auto-starts on login
    InstallService {
        #[arg(long, default_value = "0.0.0.0:53318")]
        bind: SocketAddr,
        #[arg(long, default_value_t = default_alias())]
        alias: String,
        #[arg(long, default_value = "lanquic-wifi")]
        token: String,
        #[arg(long)]
        inbox: Option<PathBuf>,
        #[arg(long)]
        no_enable: bool,
        #[arg(long)]
        uninstall: bool,
    },
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Send a structured AgentEnvelope over MessageKind::AgentJson
    Send {
        target: String,
        #[arg(long, default_value = "request")]
        kind: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        summary: String,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long)]
        reply_to: Option<String>,
        #[arg(long)]
        data: Option<String>,
        #[arg(long)]
        requires_approval: bool,
        #[arg(long)]
        approved: Option<bool>,
        #[arg(long, default_value = "lanquic-wifi")]
        token: String,
        #[arg(long, default_value_t = default_alias())]
        alias: String,
    },
    /// Send a structured request and optionally wait for a matching reply on agent_bus.jsonl
    Ask {
        target: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        summary: String,
        #[arg(long)]
        data: Option<String>,
        #[arg(long)]
        requires_approval: bool,
        #[arg(long)]
        wait: bool,
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
        #[arg(long)]
        inbox: Option<PathBuf>,
        #[arg(long, default_value = "lanquic-wifi")]
        token: String,
        #[arg(long, default_value_t = default_alias())]
        alias: String,
    },
    /// Read or follow the dedicated agent_bus.jsonl stream
    Inbox {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        unread: bool,
        #[arg(long)]
        follow: bool,
        #[arg(long)]
        inbox: Option<PathBuf>,
    },
    /// Query a peer's OS, arch, glibc version, and free disk space
    Caps {
        target: String,
        #[arg(long, default_value = "lanquic-wifi")]
        token: String,
    },
    /// Transfer files and send one atomic Handoff card referencing their BLAKE3 digests
    Handoff {
        target: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        summary: String,
        #[arg(long, default_value_t = 2)]
        lanes: usize,
        #[arg(long, default_value = "lanquic-wifi")]
        token: String,
        #[arg(long, default_value_t = default_alias())]
        alias: String,
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
}

pub fn render_systemd_unit(
    exe: &Path,
    bind: SocketAddr,
    alias: &str,
    token: &str,
    inbox: &Path,
) -> String {
    format!(
        "[Unit]\n\
Description=lanquic offline Wi-Fi QUIC peer daemon\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={exe} daemon --bind {bind} --alias \"{alias}\" --token \"{token}\" --inbox \"{inbox}\"\n\
Restart=on-failure\n\
RestartSec=2\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        exe = exe.display(),
        alias = alias.replace('"', "\\\""),
        token = token.replace('"', "\\\""),
        inbox = inbox.display(),
    )
}

fn systemd_unit_path() -> Result<PathBuf> {
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|s| !s.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        })
        .context("neither XDG_CONFIG_HOME nor HOME is set")?;
    Ok(base.join("systemd").join("user").join("lanquic.service"))
}

fn default_alias() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
        .unwrap_or_else(|_| "lanquic-node".into())
}

fn default_inbox() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join("Downloads").join("lanquic-inbox");
        }
    }
    PathBuf::from("./lanquic-inbox")
}

/// Resolves `IP:PORT`, bare `IP`, or a peer alias (e.g. `"Hot Raspberry"`).
async fn resolve_target_addr(s: &str, token: &str) -> Result<SocketAddr> {
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, DEFAULT_QUIC_PORT));
    }
    let needle = s.trim().to_ascii_lowercase();
    let sock = default_socket_path();
    let peers = match query_daemon_peers(&sock).await {
        Ok(p) if !p.is_empty() => p,
        _ => scan_once(token, Duration::from_millis(1600)).await,
    };
    if let Some(found) = peers
        .into_iter()
        .find(|p| p.alias.to_ascii_lowercase() == needle || p.device_id.starts_with(&needle))
    {
        return Ok(found.addr);
    }
    bail!("could not resolve peer '{s}' (pass IP:PORT, bare IP, or an active peer alias)")
}

async fn ephemeral_client_node(alias: String, token: String) -> Result<LanNode> {
    let identity = Identity::load_or_create(&default_config_dir())?;
    let cfg = NodeConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        alias,
        token,
        inbox_dir: std::env::temp_dir().join("lanquic-client"),
        identity,
        enable_discovery: false,
    };
    LanNode::start(cfg).await
}

fn print_inbox_event(ev: &NodeEvent, as_json: bool) {
    if as_json {
        if let Ok(line) = serde_json::to_string(ev) {
            println!("{line}");
        }
        return;
    }
    match ev {
        NodeEvent::MessageReceived {
            from_alias,
            kind,
            payload,
            ..
        } => {
            let tag = if matches!(kind, MessageKind::AgentJson) {
                "JSON"
            } else {
                "MSG"
            };
            println!("[{tag} from {from_alias}] {payload}");
        }
        NodeEvent::FileCompleted {
            file_name,
            direction,
            total_bytes,
            chunks_skipped,
            total_chunks,
            elapsed_ms,
            saved_path,
            ..
        } => println!(
            "[FILE {direction}] {file_name} ({:.2} MB, {:.1} ms, delta {chunks_skipped}/{total_chunks}) -> {}",
            *total_bytes as f64 / 1_000_000.0,
            elapsed_ms,
            saved_path.as_deref().unwrap_or("")
        ),
        NodeEvent::System { text } => println!("[SYS] {text}"),
        NodeEvent::FileProgress { .. } => {}
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let json_out_flag = cli.json;

    match cli.cmd {
        Command::Daemon {
            bind,
            alias,
            token,
            inbox,
            sock,
            no_discovery,
        } => {
            let inbox = inbox.unwrap_or_else(default_inbox);
            let sock = sock.unwrap_or_else(default_socket_path);
            let identity = Identity::load_or_create(&default_config_dir())?;
            let cfg = NodeConfig {
                bind_addr: bind,
                alias: alias.clone(),
                token,
                inbox_dir: inbox.clone(),
                identity: identity.clone(),
                enable_discovery: !no_discovery,
            };
            let node = LanNode::start(cfg).await?;
            let lan_ip = detect_primary_lan_ipv4()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| node.local_addr.ip().to_string());

            println!("lanquic daemon listening");
            println!("  alias:     {alias}");
            println!("  device_id: {}", identity.device_id);
            println!("  quic:      {lan_ip}:{} (UDP, Ed25519 mTLS 1.3 + BBR)", node.local_addr.port());
            println!("  inbox:     {}", inbox.display());
            println!("  control:   {}", sock.display());
            println!("  policy:    LAN/Wi-Fi only (zero internet)");

            let mut ev_rx = node.events.subscribe();
            tokio::spawn(async move {
                while let Ok(ev) = ev_rx.recv().await {
                    match ev {
                        NodeEvent::MessageReceived { .. } | NodeEvent::FileCompleted { .. } => {
                            print_inbox_event(&ev, json_out_flag);
                        }
                        _ => {}
                    }
                }
            });

            let sock_node = node.clone();
            tokio::spawn(async move {
                let _ = run_control_socket(sock_node, sock).await;
            });

            tokio::signal::ctrl_c().await?;
            node.shutdown();
        }
        Command::Gui {
            alias,
            token,
            inbox,
        } => {
            let inbox = inbox.unwrap_or_else(default_inbox);
            let sibling = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("lanquic-app")));
            let app_bin = match sibling.filter(|p| p.exists()) {
                Some(p) => p,
                None => PathBuf::from("lanquic-app"),
            };
            SysCommand::new(&app_bin)
                .args(["--alias", &alias, "--token", &token])
                .arg("--inbox")
                .arg(&inbox)
                .spawn()
                .with_context(|| {
                    format!(
                        "failed to launch standalone desktop app '{}' (build with `cargo build --release --features gui --bin lanquic-app`)",
                        app_bin.display()
                    )
                })?;
            if json_out_flag {
                println!("{}", serde_json::json!({"ok": true, "app": app_bin.display().to_string()}));
            } else {
                println!("Launched standalone desktop app: {}", app_bin.display());
            }
        }
        Command::Status { sock } => {
            let sock = sock.unwrap_or_else(default_socket_path);
            let status = query_daemon_status(&sock).await?;
            if json_out_flag {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!("alias:     {}", status.alias);
                println!("device_id: {}", status.device_id);
                println!("quic:      {}", status.local_addr);
                println!("inbox:     {}", status.inbox_dir);
                println!("peers:     {}", status.peers.len());
                for p in status.peers {
                    println!("  - {}  {}  (id:{})", p.alias, p.addr, p.device_id);
                }
            }
        }
        Command::Inbox {
            limit,
            follow,
            inbox,
        } => {
            let path = inbox.unwrap_or_else(default_inbox).join("messages.jsonl");
            let mut pos = 0u64;
            if path.exists() {
                let f = File::open(&path)?;
                let mut reader = BufReader::new(f);
                let mut lines = Vec::new();
                let mut buf = String::new();
                while reader.read_line(&mut buf)? > 0 {
                    lines.push(buf.trim_end().to_string());
                    buf.clear();
                }
                pos = reader.stream_position().unwrap_or(0);
                let start = lines.len().saturating_sub(limit);
                for line in &lines[start..] {
                    if let Ok(ev) = serde_json::from_str::<NodeEvent>(line) {
                        print_inbox_event(&ev, json_out_flag);
                    }
                }
            }
            if follow {
                loop {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    let Ok(mut f) = File::open(&path) else {
                        continue;
                    };
                    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                    if len < pos {
                        pos = 0;
                    }
                    if len > pos {
                        f.seek(SeekFrom::Start(pos))?;
                        let mut reader = BufReader::new(f);
                        let mut buf = String::new();
                        while reader.read_line(&mut buf)? > 0 {
                            if let Ok(ev) = serde_json::from_str::<NodeEvent>(buf.trim_end()) {
                                print_inbox_event(&ev, json_out_flag);
                            }
                            buf.clear();
                        }
                        pos = reader.stream_position().unwrap_or(pos);
                    }
                }
            }
        }
        Command::Peers {
            timeout_ms,
            token,
            sock,
        } => {
            let sock = sock.unwrap_or_else(default_socket_path);
            let peers = match query_daemon_peers(&sock).await {
                Ok(p) if !p.is_empty() => p,
                _ => scan_once(&token, Duration::from_millis(timeout_ms)).await,
            };
            if json_out_flag {
                println!("{}", serde_json::to_string_pretty(&peers)?);
            } else if peers.is_empty() {
                println!("No active lanquic peers found on Wi-Fi.");
            } else {
                for p in peers {
                    println!("{}  {}  (id:{})", p.alias, p.addr, p.device_id);
                }
            }
        }
        Command::Ping {
            target,
            count,
            token,
        } => {
            let addr = resolve_target_addr(&target, &token).await?;
            let node = ephemeral_client_node(default_alias(), token).await?;
            let mut samples = Vec::with_capacity(count as usize);
            let mut peer_alias = String::new();
            for seq in 0..count {
                let (rtt, resp) = node.ping(addr, seq).await?;
                peer_alias = resp.server_alias;
                samples.push(rtt.as_secs_f64() * 1000.0);
            }
            let st = summarize_latency(samples);
            if json_out_flag {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "peer_alias": peer_alias,
                        "addr": addr.to_string(),
                        "count": count,
                        "min_ms": st.min_ms,
                        "median_ms": st.median_ms,
                        "p95_ms": st.p95_ms,
                        "max_ms": st.max_ms,
                    }))?
                );
            } else {
                println!(
                    "ping {peer_alias} ({addr}): {count} probes | min {:.2} ms | median {:.2} ms | p95 {:.2} ms | max {:.2} ms",
                    st.min_ms, st.median_ms, st.p95_ms, st.max_ms
                );
            }
            node.shutdown();
        }
        Command::Msg {
            target,
            text,
            agent_json,
            token,
            alias,
        } => {
            let addr = resolve_target_addr(&target, &token).await?;
            let node = ephemeral_client_node(alias, token).await?;
            let kind = if agent_json {
                MessageKind::AgentJson
            } else {
                MessageKind::Chat
            };
            let (rtt, ack) = node.send_message(addr, kind, text).await?;
            let rtt_ms = rtt.as_secs_f64() * 1000.0;
            if json_out_flag {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "target": addr.to_string(),
                        "msg_id": ack.msg_id,
                        "rtt_ms": rtt_ms,
                    }))?
                );
            } else {
                println!("delivered msg_id={} in {:.2} ms", ack.msg_id, rtt_ms);
            }
            node.shutdown();
        }
        Command::Send {
            target,
            path,
            lanes,
            token,
            alias,
        } => {
            let addr = resolve_target_addr(&target, &token).await?;
            let node = ephemeral_client_node(alias, token).await?;
            let summaries = node.send_path(addr, &path, lanes).await?;
            if json_out_flag {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "target": addr.to_string(),
                        "transfers": summaries,
                    }))?
                );
            } else {
                for s in summaries {
                    println!(
                        "sent {} ({:.2} MB, {} lanes, skipped {}/{} chunks) in {:.2} ms -> {:.1} MB/s ({:.1} MiB/s) blake3={} saved={}",
                        s.file_name,
                        s.total_bytes as f64 / 1_000_000.0,
                        s.lanes,
                        s.chunks_skipped,
                        s.total_chunks,
                        s.elapsed_ms,
                        s.mb_per_sec,
                        s.mib_per_sec,
                        &s.blake3_hex[..16],
                        s.saved_path
                    );
                }
            }
            node.shutdown();
        }
        Command::Agent { cmd } => {
            match cmd {
                AgentCmd::Send {
                    target,
                    kind,
                    title,
                    summary,
                    task_id,
                    reply_to,
                    data,
                    requires_approval,
                    approved,
                    token,
                    alias,
                } => {
                    let addr = resolve_target_addr(&target, &token).await?;
                    let msg_type = AgentMsgType::from_cli(&kind);
                    let mut env = AgentEnvelope::new(msg_type, title, summary);
                    if let Some(tid) = task_id {
                        env.task_id = tid;
                    }
                    env.reply_to = reply_to;
                    if let Some(raw_data) = data {
                        env.data = serde_json::from_str(&raw_data)
                            .context("--data must be valid JSON")?;
                    }
                    if requires_approval {
                        env.requires_approval = true;
                    }
                    env.approved = approved;
                    let payload = env.to_json_string()?;
                    let node = ephemeral_client_node(alias, token).await?;
                    let (rtt, ack) = node
                        .send_message(addr, MessageKind::AgentJson, payload)
                        .await?;
                    if json_out_flag {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "ok": ack.ok,
                                "task_id": env.task_id,
                                "msg_id": ack.msg_id,
                                "target": addr.to_string(),
                                "rtt_ms": rtt.as_secs_f64() * 1000.0,
                            }))?
                        );
                    } else {
                        println!(
                            "Agent {} sent to {} (task_id={}, {:.2} ms)",
                            env.msg_type.label(),
                            addr,
                            env.task_id,
                            rtt.as_secs_f64() * 1000.0
                        );
                    }
                    node.shutdown();
                }
                AgentCmd::Ask {
                    target,
                    title,
                    summary,
                    data,
                    requires_approval,
                    wait,
                    timeout_secs,
                    inbox,
                    token,
                    alias,
                } => {
                    let addr = resolve_target_addr(&target, &token).await?;
                    let inbox_dir = inbox.unwrap_or_else(default_inbox);
                    let bus_path = inbox_dir.join("agent_bus.jsonl");
                    let start_offset = fs::metadata(&bus_path).map(|m| m.len()).unwrap_or(0);
                    let msg_type = if requires_approval {
                        AgentMsgType::ApprovalRequest
                    } else {
                        AgentMsgType::Request
                    };
                    let mut env = AgentEnvelope::new(msg_type, title, summary);
                    if let Some(raw_data) = data {
                        env.data = serde_json::from_str(&raw_data)
                            .context("--data must be valid JSON")?;
                    }
                    let task_id = env.task_id.clone();
                    let payload = env.to_json_string()?;
                    let node = ephemeral_client_node(alias, token).await?;
                    let (rtt, ack) = node
                        .send_message(addr, MessageKind::AgentJson, payload)
                        .await?;
                    node.shutdown();

                    if !wait {
                        if json_out_flag {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "ok": ack.ok,
                                    "task_id": task_id,
                                    "msg_id": ack.msg_id,
                                    "rtt_ms": rtt.as_secs_f64() * 1000.0,
                                }))?
                            );
                        } else {
                            println!("Asked {addr} (task_id={task_id}, {:.2} ms)", rtt.as_secs_f64() * 1000.0);
                        }
                    } else {
                        let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
                        let mut offset = start_offset;
                        let mut matched: Option<AgentEnvelope> = None;
                        while std::time::Instant::now() < deadline {
                            if let Ok(mut f) = File::open(&bus_path) {
                                if f.seek(SeekFrom::Start(offset)).is_ok() {
                                    let mut reader = BufReader::new(f);
                                    let mut line = String::new();
                                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                                        offset += line.len() as u64;
                                        if let Ok(NodeEvent::MessageReceived { payload, .. }) =
                                            serde_json::from_str::<NodeEvent>(line.trim())
                                        {
                                            let cand = AgentEnvelope::parse_or_wrap(&payload);
                                            if cand.task_id == task_id
                                                || cand.reply_to.as_deref() == Some(task_id.as_str())
                                            {
                                                matched = Some(cand);
                                                break;
                                            }
                                        }
                                        line.clear();
                                    }
                                }
                            }
                            if matched.is_some() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }
                        match matched {
                            Some(reply) => {
                                if json_out_flag {
                                    println!("{}", serde_json::to_string_pretty(&reply)?);
                                } else {
                                    println!(
                                        "[{}] {} (task_id={}): {}",
                                        reply.msg_type.label(),
                                        reply.title,
                                        reply.task_id,
                                        reply.summary
                                    );
                                }
                            }
                            None => bail!("timed out after {timeout_secs}s waiting for reply to {task_id}"),
                        }
                    }
                }
                AgentCmd::Inbox {
                    limit,
                    unread,
                    follow,
                    inbox,
                } => {
                    let inbox_dir = inbox.unwrap_or_else(default_inbox);
                    let bus_path = inbox_dir.join("agent_bus.jsonl");
                    let cursor_path = inbox_dir.join(".agent_cursor");
                    let start_offset = if unread {
                        fs::read_to_string(&cursor_path)
                            .ok()
                            .and_then(|s| s.trim().parse::<u64>().ok())
                            .unwrap_or(0)
                    } else {
                        0
                    };
                    let mut offset = start_offset;
                    if bus_path.exists() {
                        let mut f = File::open(&bus_path)?;
                        let meta_len = f.metadata()?.len();
                        if offset > meta_len {
                            offset = 0;
                        }
                        f.seek(SeekFrom::Start(offset))?;
                        let lines: Vec<String> = BufReader::new(f)
                            .lines()
                            .map_while(std::result::Result::ok)
                            .collect();
                        let slice = if unread || lines.len() <= limit {
                            &lines[..]
                        } else {
                            &lines[lines.len() - limit..]
                        };
                        for l in slice {
                            println!("{l}");
                        }
                        offset = meta_len;
                        if unread {
                            let _ = fs::write(&cursor_path, offset.to_string());
                        }
                    }
                    if follow {
                        loop {
                            if let Ok(mut f) = File::open(&bus_path) {
                                let meta_len = f.metadata().map(|m| m.len()).unwrap_or(0);
                                if meta_len > offset && f.seek(SeekFrom::Start(offset)).is_ok() {
                                    let mut reader = BufReader::new(f);
                                    let mut line = String::new();
                                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                                        offset += line.len() as u64;
                                        print!("{line}");
                                        line.clear();
                                    }
                                    if unread {
                                        let _ = fs::write(&cursor_path, offset.to_string());
                                    }
                                }
                            }
                            tokio::time::sleep(Duration::from_millis(300)).await;
                        }
                    }
                }
                AgentCmd::Caps { target, token } => {
                    let addr = resolve_target_addr(&target, &token).await?;
                    let node = ephemeral_client_node(default_alias(), token).await?;
                    let caps = node.query_capabilities(addr).await?;
                    node.shutdown();
                    if json_out_flag {
                        println!("{}", serde_json::to_string_pretty(&caps)?);
                    } else {
                        println!(
                            "{} ({}) — {} · {} · glibc {} · {:.1}/{:.1} GB free",
                            caps.alias,
                            addr,
                            caps.os,
                            caps.arch,
                            caps.glibc,
                            caps.free_disk_gb,
                            caps.total_disk_gb
                        );
                    }
                }
                AgentCmd::Handoff {
                    target,
                    title,
                    summary,
                    lanes,
                    token,
                    alias,
                    paths,
                } => {
                    let addr = resolve_target_addr(&target, &token).await?;
                    let node = ephemeral_client_node(alias, token).await?;
                    let mut files = Vec::new();
                    for p in &paths {
                        let summaries = node.send_path(addr, p, lanes).await?;
                        for s in summaries {
                            files.push(HandoffFile {
                                file_name: s.file_name,
                                bytes: s.total_bytes,
                                blake3_hex: s.blake3_hex,
                                saved_path: Some(s.saved_path),
                            });
                        }
                    }
                    let mut env = AgentEnvelope::new(AgentMsgType::Handoff, title, summary);
                    env.files = files;
                    let payload = env.to_json_string()?;
                    let (rtt, ack) = node
                        .send_message(addr, MessageKind::AgentJson, payload)
                        .await?;
                    node.shutdown();
                    if json_out_flag {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "ok": ack.ok,
                                "task_id": env.task_id,
                                "msg_id": ack.msg_id,
                                "files": env.files,
                                "rtt_ms": rtt.as_secs_f64() * 1000.0,
                            }))?
                        );
                    } else {
                        println!(
                            "Handoff sent to {addr} ({} file(s), task_id={}, {:.2} ms)",
                            env.files.len(),
                            env.task_id,
                            rtt.as_secs_f64() * 1000.0
                        );
                    }
                }
            }
        }
        Command::Tui {
            bind,
            alias,
            token,
            inbox,
            peer,
        } => {
            let inbox = inbox.unwrap_or_else(default_inbox);
            let identity = Identity::load_or_create(&default_config_dir())?;
            let cfg = NodeConfig {
                bind_addr: bind,
                alias,
                token: token.clone(),
                inbox_dir: inbox,
                identity,
                enable_discovery: true,
            };
            let node = LanNode::start(cfg).await?;
            let initial_peer = match peer {
                Some(s) => Some(resolve_target_addr(&s, &token).await?),
                None => None,
            };
            run_tui(node, initial_peer).await?;
        }
        Command::Bench {
            target,
            size_mib,
            lanes,
            token,
            json_out,
        } => {
            let addr = resolve_target_addr(&target, &token).await?;
            let lanes_list: Vec<usize> = lanes
                .split(',')
                .filter_map(|s| s.trim().parse::<usize>().ok())
                .collect();
            let node = ephemeral_client_node(default_alias(), token).await?;
            let report = run_bench(&node, addr, size_mib, lanes_list).await?;
            if json_out_flag {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("=== lanquic benchmark -> {} ({} MiB) ===", report.target, report.size_mib);
                println!(
                    "  idle chat RTT:   min {:.2} ms | median {:.2} ms | p95 {:.2} ms | max {:.2} ms",
                    report.idle_chat_latency.min_ms,
                    report.idle_chat_latency.median_ms,
                    report.idle_chat_latency.p95_ms,
                    report.idle_chat_latency.max_ms
                );
                for r in &report.lane_results {
                    let loaded = r
                        .loaded_chat_latency
                        .as_ref()
                        .map(|l| format!(" | loaded chat med {:.2} ms (p95 {:.2} ms)", l.median_ms, l.p95_ms))
                        .unwrap_or_default();
                    println!(
                        "  {} lane(s):        {:.1} MB/s ({:.1} MiB/s) in {:.1} ms [skip {}/{}]{loaded}",
                        r.lanes, r.mb_per_sec, r.mib_per_sec, r.elapsed_ms, r.chunks_skipped, r.total_chunks
                    );
                }
                println!(
                    "  delta re-send:   {:.1} MB/s eff. in {:.1} ms [skip {}/{} chunks]",
                    report.delta_resend.mb_per_sec,
                    report.delta_resend.elapsed_ms,
                    report.delta_resend.chunks_skipped,
                    report.delta_resend.total_chunks
                );
            }
            if let Some(out) = json_out {
                fs::write(&out, serde_json::to_string_pretty(&report)?)?;
                if !json_out_flag {
                    println!("  saved JSON:      {}", out.display());
                }
            }
            node.shutdown();
        }
        Command::InstallService {
            bind,
            alias,
            token,
            inbox,
            no_enable,
            uninstall,
        } => {
            let unit_path = systemd_unit_path()?;
            if uninstall {
                let _ = SysCommand::new("systemctl")
                    .args(["--user", "disable", "--now", "lanquic.service"])
                    .status();
                if unit_path.exists() {
                    fs::remove_file(&unit_path)?;
                }
                let _ = SysCommand::new("systemctl")
                    .args(["--user", "daemon-reload"])
                    .status();
                println!("Removed {}", unit_path.display());
            } else {
                let inbox = inbox.unwrap_or_else(default_inbox);
                let exe = std::env::current_exe().context("failed to resolve current binary path")?;
                if let Some(parent) = unit_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let unit = render_systemd_unit(&exe, bind, &alias, &token, &inbox);
                fs::write(&unit_path, unit)?;
                println!("Wrote {}", unit_path.display());
                if !no_enable {
                    let st1 = SysCommand::new("systemctl")
                        .args(["--user", "daemon-reload"])
                        .status()
                        .context("failed to invoke systemctl --user daemon-reload")?;
                    if !st1.success() {
                        bail!("systemctl --user daemon-reload failed with {st1}");
                    }
                    let st2 = SysCommand::new("systemctl")
                        .args(["--user", "enable", "--now", "lanquic.service"])
                        .status()
                        .context("failed to invoke systemctl --user enable --now lanquic.service")?;
                    if !st2.success() {
                        bail!("systemctl --user enable --now lanquic.service failed with {st2}");
                    }
                    println!("Enabled and started lanquic.service (auto-starts on login).");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_systemd_unit() {
        let unit = render_systemd_unit(
            Path::new("/home/user/bin/lanquic"),
            "0.0.0.0:53318".parse().unwrap(),
            "Hot Raspberry",
            "lanquic-wifi",
            Path::new("/home/user/Downloads/lanquic-inbox"),
        );
        assert!(unit.contains(
            "ExecStart=/home/user/bin/lanquic daemon --bind 0.0.0.0:53318 --alias \"Hot Raspberry\" --token \"lanquic-wifi\" --inbox \"/home/user/Downloads/lanquic-inbox\""
        ));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("WantedBy=default.target"));
    }
}
