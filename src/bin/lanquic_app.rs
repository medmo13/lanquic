use anyhow::Result;
use chrono::{Local, TimeZone};
use clap::Parser;
use eframe::egui;
use egui::{
    Align, Color32, CornerRadius, FontId, Frame, Layout, Margin, RichText, Stroke, Vec2,
    ViewportCommand,
};
use lanquic::agent::{AgentEnvelope, AgentMsgType, PeerCapabilities};
use lanquic::crypto::{default_config_dir, Identity};
use lanquic::daemon::{default_socket_path, query_daemon_peers, LanNode, NodeConfig};
use lanquic::discovery::{active_lan_scan, now_ms, scan_once, PeerEntry};
use lanquic::lan_guard::detect_primary_lan_ipv4;
use lanquic::protocol::{MessageKind, NodeEvent};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// Calm, minimalist light palette (LocalSend + WhatsApp inspired)
const BG_CANVAS: Color32 = Color32::from_rgb(245, 247, 250); // #F5F7FA
const BG_WHITE: Color32 = Color32::from_rgb(255, 255, 255); // #FFFFFF
const BG_SUBTLE: Color32 = Color32::from_rgb(241, 245, 249); // #F1F5F9
const BG_CODE: Color32 = Color32::from_rgb(246, 248, 251);
const BORDER: Color32 = Color32::from_rgb(226, 232, 240); // #E2E8F0
const TEAL: Color32 = Color32::from_rgb(15, 157, 142); // #0F9D8E
const TEAL_DARK: Color32 = Color32::from_rgb(11, 118, 107);
const TEAL_OUT: Color32 = Color32::from_rgb(221, 247, 242); // #DDF7F2
const TEAL_SOFT: Color32 = Color32::from_rgb(230, 247, 245); // #E6F7F5
const TEAL_BORDER: Color32 = Color32::from_rgb(167, 227, 218);
const TEXT_DARK: Color32 = Color32::from_rgb(15, 23, 42); // #0F172A
const TEXT_MUTED: Color32 = Color32::from_rgb(100, 116, 139); // #64748B
const TEXT_LIGHT: Color32 = Color32::from_rgb(148, 163, 184); // #94A3B8
const GREEN: Color32 = Color32::from_rgb(16, 185, 129); // #10B981
const GREEN_SOFT: Color32 = Color32::from_rgb(232, 250, 242);
const AMBER: Color32 = Color32::from_rgb(176, 108, 0);
const AMBER_SOFT: Color32 = Color32::from_rgb(254, 245, 224);
const BLUE: Color32 = Color32::from_rgb(37, 99, 235);
const BLUE_SOFT: Color32 = Color32::from_rgb(235, 242, 255);
const ROSE: Color32 = Color32::from_rgb(210, 48, 79);
const ROSE_SOFT: Color32 = Color32::from_rgb(254, 235, 239);

const COLLAPSE_LINES: usize = 6;
const COLLAPSE_CHARS: usize = 320;

#[derive(Parser)]
#[command(name = "lanquic-app", about = "Minimalist native desktop app for lanquic")]
struct Args {
    #[arg(long)]
    alias: Option<String>,
    #[arg(long)]
    token: Option<String>,
    #[arg(long)]
    inbox: Option<PathBuf>,
    #[arg(long)]
    screenshot: Option<PathBuf>,
    #[arg(long)]
    tab: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct GuiSettings {
    alias: String,
    token: String,
    lanes: usize,
    inbox_dir: String,
    minimize_to_tray: bool,
}

impl Default for GuiSettings {
    fn default() -> Self {
        Self {
            alias: default_alias(),
            token: "lanquic-wifi".into(),
            lanes: 2,
            inbox_dir: default_inbox().display().to_string(),
            minimize_to_tray: false,
        }
    }
}

fn settings_file_path() -> PathBuf {
    default_config_dir().join("settings.json")
}

fn load_settings() -> GuiSettings {
    let Ok(text) = fs::read_to_string(settings_file_path()) else {
        return GuiSettings::default();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

fn save_settings(settings: &GuiSettings) {
    let path = settings_file_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(settings) {
        let _ = fs::write(&path, json);
    }
}

fn default_alias() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
        .unwrap_or_else(|_| "My PC".into())
}

fn default_inbox() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join("Downloads").join("lanquic-inbox");
        }
    }
    PathBuf::from("./lanquic-inbox")
}

fn history_file_path() -> PathBuf {
    default_config_dir().join("history.jsonl")
}

fn agent_history_file_path() -> PathBuf {
    default_config_dir().join("agent_history.jsonl")
}

fn favorites_file_path() -> PathBuf {
    default_config_dir().join("favorites.json")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Chat,
    Agents,
    Inbox,
}

#[derive(Clone, Serialize, Deserialize)]
struct AgentFeedItem {
    id: String,
    outgoing: bool,
    peer: String,
    env: AgentEnvelope,
    ts_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
enum FeedItem {
    ChatTx {
        id: String,
        to_alias: String,
        text: String,
        ts_ms: u64,
        rtt_ms: Option<f64>,
    },
    ChatRx {
        id: String,
        from: String,
        text: String,
        is_json: bool,
        ts_ms: u64,
    },
    FileDone {
        id: String,
        outgoing: bool,
        file_name: String,
        bytes: u64,
        mb_per_sec: f64,
        skipped: u32,
        total_chunks: u32,
        blake3_short: String,
        saved_path: Option<String>,
        ts_ms: u64,
    },
    Notice {
        id: String,
        text: String,
        ts_ms: u64,
    },
}

impl FeedItem {
    fn id(&self) -> &str {
        match self {
            Self::ChatTx { id, .. }
            | Self::ChatRx { id, .. }
            | Self::FileDone { id, .. }
            | Self::Notice { id, .. } => id,
        }
    }

    fn ts_ms(&self) -> u64 {
        match self {
            Self::ChatTx { ts_ms, .. }
            | Self::ChatRx { ts_ms, .. }
            | Self::FileDone { ts_ms, .. }
            | Self::Notice { ts_ms, .. } => *ts_ms,
        }
    }

    fn matches_query(&self, q_lower: &str) -> bool {
        if q_lower.is_empty() {
            return true;
        }
        match self {
            Self::ChatTx { text, to_alias, .. } => {
                text.to_lowercase().contains(q_lower) || to_alias.to_lowercase().contains(q_lower)
            }
            Self::ChatRx { text, from, .. } => {
                text.to_lowercase().contains(q_lower) || from.to_lowercase().contains(q_lower)
            }
            Self::FileDone {
                file_name,
                saved_path,
                ..
            } => {
                file_name.to_lowercase().contains(q_lower)
                    || saved_path
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(q_lower)
            }
            Self::Notice { text, .. } => text.to_lowercase().contains(q_lower),
        }
    }
}

#[derive(Clone)]
struct ReplyTarget {
    sender: String,
    snippet: String,
}

#[derive(Clone)]
enum ForwardPayload {
    Text { label: String, text: String },
    File { file_name: String, path: PathBuf },
}

struct ActiveProgress {
    label: String,
    ratio: f32,
    mb_per_sec: f64,
    done_bytes: u64,
    total_bytes: u64,
}

struct ResumableTransfer {
    addr: SocketAddr,
    path: PathBuf,
    file_name: String,
    reason: String,
}

struct SettingsDraft {
    alias: String,
    token: String,
    show_token: bool,
    lanes: usize,
    inbox_dir: String,
    minimize_to_tray: bool,
}

enum UiMsg {
    Peers(Vec<PeerEntry>),
    ScanFinished {
        results: Vec<(PeerEntry, Option<f64>)>,
        subnet: String,
    },
    PingOk {
        addr: SocketAddr,
        median_ms: f64,
        alias: String,
    },
    MsgSent {
        id: String,
        to_alias: String,
        text: String,
        rtt_ms: f64,
    },
    Progress(ActiveProgress),
    TransferInterrupted {
        addr: SocketAddr,
        path: PathBuf,
        name: String,
        reason: String,
    },
    TransferFinished,
    ClipChangedText {
        hash: [u8; 32],
        text: String,
    },
    ClipChangedPng {
        hash: [u8; 32],
        bytes: Vec<u8>,
    },
    ShowWindow,
    QuitApp,
    TrayReady(bool),
    AgentSent {
        id: String,
        to_alias: String,
        env: AgentEnvelope,
        rtt_ms: f64,
    },
    PeerCaps {
        addr: SocketAddr,
        caps: PeerCapabilities,
    },
    ClipSeedHash(Option<[u8; 32]>),
    PastePng(Vec<u8>),
    PasteText(String),
    PickedInboxDir(String),
    NodeEv(NodeEvent),
    Error(String),
    Notice(String),
}

enum BubbleAction {
    Copy { id: String, text: String },
    Reply(ReplyTarget),
    Forward(ForwardPayload),
    ToggleExpand(String),
}

struct LanQuicApp {
    alias: String,
    token: String,
    token_shared: Arc<Mutex<String>>,
    lan_ip: String,
    inbox_dir: PathBuf,
    minimize_to_tray: bool,
    rt: Arc<tokio::runtime::Runtime>,
    node: Arc<LanNode>,
    node_ev_task: Option<tokio::task::JoinHandle<()>>,
    tx: Sender<UiMsg>,
    rx: Receiver<UiMsg>,

    tab: Tab,
    peers: Vec<PeerEntry>,
    manual_peers: Vec<PeerEntry>,
    favorites: Vec<PeerEntry>,
    peer_filter: String,
    scanning: bool,
    scan_status: Option<String>,
    selected_addr: Option<SocketAddr>,
    rtts: HashMap<SocketAddr, f64>,
    unread: HashMap<String, usize>,
    manual_input: String,
    msg_input: String,
    lanes: usize,

    search_open: bool,
    search_query: String,
    reply_to: Option<ReplyTarget>,
    forward_modal: Option<ForwardPayload>,
    settings_open: bool,
    settings_draft: Option<SettingsDraft>,

    // Phase 1: inline image thumbnail cache
    thumbs: HashMap<String, Option<egui::TextureHandle>>,

    // Phase 2: transfer cancel & resume
    cancel_flag: Option<Arc<AtomicBool>>,
    active_tx: Option<(SocketAddr, PathBuf, String)>,
    resumable_tx: Option<ResumableTransfer>,

    // Phase 3: optional live clipboard sync (off by default)
    clip_sync_peers: HashSet<SocketAddr>,
    last_clip_hash: Option<[u8; 32]>,
    last_rx_clip_hash: Option<[u8; 32]>,
    last_clip_poll: Instant,
    clip_poll_busy: Arc<AtomicBool>,

    // Phase 5: system tray state
    tray_active: bool,
    really_quit: bool,
    quit_flag: Arc<AtomicBool>,

    // Agent coordination channel (isolated from human Chat)
    agent_feed: Vec<AgentFeedItem>,
    agent_seen_ids: HashSet<String>,
    agent_expanded_json: HashSet<String>,
    agent_unread: usize,
    agent_kind: AgentMsgType,
    agent_title: String,
    agent_summary: String,
    decided_tasks: HashMap<String, bool>,
    peer_caps: HashMap<SocketAddr, PeerCapabilities>,
    last_agent_inbox_size: u64,

    feed: Vec<FeedItem>,
    seen_ids: HashSet<String>,
    expanded_ids: HashSet<String>,
    copied_flash: Option<(String, Instant)>,
    progress: Option<ActiveProgress>,
    last_inbox_poll: Instant,
    last_inbox_size: u64,
    startup_done: bool,

    screenshot_path: Option<PathBuf>,
    frame_count: u32,
    screenshot_requested: bool,
}

impl LanQuicApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        settings: GuiSettings,
        screenshot_path: Option<PathBuf>,
        initial_tab: Tab,
        rt: Arc<tokio::runtime::Runtime>,
        node: Arc<LanNode>,
    ) -> Self {
        apply_light_theme(&cc.egui_ctx);
        let (tx, rx) = mpsc::channel();
        let inbox_dir = PathBuf::from(&settings.inbox_dir);
        let token_shared = Arc::new(Mutex::new(settings.token.clone()));
        let lan_ip = detect_primary_lan_ipv4()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "127.0.0.1".into());

        // Forward live transfer events from embedded client node.
        let node_ev_task = Some(spawn_node_event_forwarder(&rt, &node, tx.clone(), cc.egui_ctx.clone()));

        // Background peer discovery loop reading live shared token.
        let tx_p = tx.clone();
        let tok_shared = token_shared.clone();
        let ctx_p = cc.egui_ctx.clone();
        rt.spawn(async move {
            let sock = default_socket_path();
            loop {
                let tok_p = tok_shared.lock().map(|s| s.clone()).unwrap_or_default();
                let peers = match query_daemon_peers(&sock).await {
                    Ok(p) if !p.is_empty() => p,
                    _ => scan_once(&tok_p, Duration::from_millis(1200)).await,
                };
                if tx_p.send(UiMsg::Peers(peers)).is_err() {
                    break;
                }
                ctx_p.request_repaint();
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });

        let quit_flag = Arc::new(AtomicBool::new(false));

        // Phase 5: spawn pure-Rust StatusNotifierItem tray (skip during headless --screenshot).
        if screenshot_path.is_none() {
            let tray_tx = tx.clone();
            let tray_ctx = cc.egui_ctx.clone();
            let tray_alias = settings.alias.clone();
            let tray_quit_flag = quit_flag.clone();
            let icon_pixmap = load_tray_icon_pixmap();
            rt.spawn(async move {
                use ksni::TrayMethods;
                let tray = LanQuicTray {
                    alias: tray_alias,
                    icon_pixmap,
                    tx: tray_tx.clone(),
                    ctx: tray_ctx.clone(),
                    quit_flag: tray_quit_flag,
                };
                match tray.spawn().await {
                    Ok(_handle) => {
                        let _ = tray_tx.send(UiMsg::TrayReady(true));
                        tray_ctx.request_repaint();
                        // Keep handle alive until channel disconnects.
                        std::future::pending::<()>().await;
                    }
                    Err(_) => {
                        let _ = tray_tx.send(UiMsg::TrayReady(false));
                    }
                }
            });
        }

        let mut app = Self {
            alias: settings.alias,
            token: settings.token,
            token_shared,
            lan_ip,
            inbox_dir,
            minimize_to_tray: settings.minimize_to_tray,
            rt,
            node,
            node_ev_task,
            tx,
            rx,
            tab: initial_tab,
            peers: Vec::new(),
            manual_peers: Vec::new(),
            favorites: load_favorites(),
            peer_filter: String::new(),
            scanning: false,
            scan_status: None,
            selected_addr: None,
            rtts: HashMap::new(),
            unread: HashMap::new(),
            manual_input: String::new(),
            msg_input: String::new(),
            lanes: settings.lanes.clamp(1, 8),
            search_open: false,
            search_query: String::new(),
            reply_to: None,
            forward_modal: None,
            settings_open: false,
            settings_draft: None,
            thumbs: HashMap::new(),
            cancel_flag: None,
            active_tx: None,
            resumable_tx: None,
            clip_sync_peers: HashSet::new(),
            last_clip_hash: None,
            last_rx_clip_hash: None,
            last_clip_poll: Instant::now(),
            clip_poll_busy: Arc::new(AtomicBool::new(false)),
            tray_active: false,
            really_quit: false,
            quit_flag,
            agent_feed: Vec::new(),
            agent_seen_ids: HashSet::new(),
            agent_expanded_json: HashSet::new(),
            agent_unread: 0,
            agent_kind: AgentMsgType::Request,
            agent_title: String::new(),
            agent_summary: String::new(),
            decided_tasks: HashMap::new(),
            peer_caps: HashMap::new(),
            last_agent_inbox_size: 0,
            feed: Vec::new(),
            seen_ids: HashSet::new(),
            expanded_ids: HashSet::new(),
            copied_flash: None,
            progress: None,
            last_inbox_poll: Instant::now() - Duration::from_secs(10),
            last_inbox_size: 0,
            startup_done: false,
            screenshot_path,
            frame_count: 0,
            screenshot_requested: false,
        };
        app.load_persistent_history();
        app.load_agent_history();
        app.poll_inbox_file();
        app.poll_agent_bus_file();
        if app.selected_addr.is_none() {
            app.selected_addr = app.favorites.first().map(|p| p.addr);
        }
        app.feed.sort_by_key(|item| item.ts_ms());
        app.agent_feed.sort_by_key(|item| item.ts_ms);
        app.startup_done = true;
        app
    }

    fn load_persistent_history(&mut self) {
        let path = history_file_path();
        let Ok(f) = File::open(&path) else {
            return;
        };
        for line in BufReader::new(f).lines().map_while(std::result::Result::ok) {
            if let Ok(item) = serde_json::from_str::<FeedItem>(line.trim()) {
                if self.seen_ids.insert(item.id().to_string()) {
                    self.feed.push(item);
                }
            }
        }
        if self.feed.len() > 500 {
            self.feed.drain(0..self.feed.len() - 500);
        }
    }

    fn load_agent_history(&mut self) {
        let path = agent_history_file_path();
        let Ok(f) = File::open(&path) else {
            return;
        };
        for line in BufReader::new(f).lines().map_while(std::result::Result::ok) {
            if let Ok(item) = serde_json::from_str::<AgentFeedItem>(line.trim()) {
                if item.env.msg_type == AgentMsgType::ApprovalDecision {
                    if let (Some(rt), Some(ok)) = (&item.env.reply_to, item.env.approved) {
                        self.decided_tasks.insert(rt.clone(), ok);
                    }
                }
                if self.agent_seen_ids.insert(item.id.clone()) {
                    self.agent_feed.push(item);
                }
            }
        }
        if self.agent_feed.len() > 300 {
            self.agent_feed.drain(0..self.agent_feed.len() - 300);
        }
    }

    fn append_agent_history(&self, item: &AgentFeedItem) {
        let path = agent_history_file_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(line) = serde_json::to_string(item) {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    fn push_agent_item(&mut self, item: AgentFeedItem, persist: bool) {
        if !self.agent_seen_ids.insert(item.id.clone()) {
            return;
        }
        if item.env.msg_type == AgentMsgType::ApprovalDecision {
            if let (Some(rt), Some(ok)) = (&item.env.reply_to, item.env.approved) {
                self.decided_tasks.insert(rt.clone(), ok);
            }
        }
        if persist {
            self.append_agent_history(&item);
        }
        if self.startup_done && !item.outgoing && self.tab != Tab::Agents {
            self.agent_unread += 1;
        }
        self.agent_feed.push(item);
    }

    fn poll_agent_bus_file(&mut self) {
        let path = self.inbox_dir.join("agent_bus.jsonl");
        let Ok(meta) = fs::metadata(&path) else {
            return;
        };
        if meta.len() == self.last_agent_inbox_size && self.startup_done {
            return;
        }
        self.last_agent_inbox_size = meta.len();
        let Ok(f) = File::open(&path) else {
            return;
        };
        for line in BufReader::new(f).lines().map_while(std::result::Result::ok) {
            if let Ok(ev) = serde_json::from_str::<NodeEvent>(line.trim()) {
                self.ingest_node_event(ev);
            }
        }
    }

    fn refresh_peer_caps(&mut self, addr: SocketAddr, ctx: &egui::Context) {
        let node = self.node.clone();
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        self.rt.spawn(async move {
            match node.query_capabilities(addr).await {
                Ok(caps) => {
                    let _ = tx.send(UiMsg::PeerCaps { addr, caps });
                }
                Err(e) => {
                    let _ = tx.send(UiMsg::Notice(format!("Caps unavailable: {e}")));
                }
            }
            ctx.request_repaint();
        });
    }

    fn send_agent_env(&mut self, addr: SocketAddr, to_alias: String, env: AgentEnvelope, ctx: &egui::Context) {
        let Ok(payload) = env.to_json_string() else {
            return;
        };
        let node = self.node.clone();
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        self.rt.spawn(async move {
            match node.send_message(addr, MessageKind::AgentJson, payload).await {
                Ok((rtt, ack)) => {
                    let _ = tx.send(UiMsg::AgentSent {
                        id: ack.msg_id,
                        to_alias,
                        env,
                        rtt_ms: rtt.as_secs_f64() * 1000.0,
                    });
                }
                Err(e) => {
                    let _ = tx.send(UiMsg::Error(e.to_string()));
                }
            }
            ctx.request_repaint();
        });
    }

    fn append_history(&self, item: &FeedItem) {
        let path = history_file_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(line) = serde_json::to_string(item) {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    fn push_item(&mut self, item: FeedItem, persist: bool) {
        if !self.seen_ids.insert(item.id().to_string()) {
            return;
        }
        if persist {
            self.append_history(&item);
        }
        self.feed.push(item);
    }

    fn all_peers(&self) -> Vec<PeerEntry> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        // Favorites pinned first, then discovered, then manual.
        for p in self
            .favorites
            .iter()
            .chain(self.peers.iter())
            .chain(self.manual_peers.iter())
        {
            if seen.insert(p.addr) {
                out.push(p.clone());
            }
        }
        out
    }

    fn is_favorite(&self, addr: SocketAddr) -> bool {
        self.favorites.iter().any(|f| f.addr == addr)
    }

    fn toggle_favorite(&mut self, peer: PeerEntry) {
        if let Some(pos) = self.favorites.iter().position(|f| f.addr == peer.addr) {
            self.favorites.remove(pos);
        } else {
            self.favorites.push(peer);
        }
        save_favorites(&self.favorites);
    }

    fn start_lan_scan(&mut self, ctx: &egui::Context) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        self.scan_status = Some("Scanning Wi-Fi subnet…".into());
        let node = self.node.clone();
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let subnet = detect_primary_lan_ipv4()
            .map(|ip| {
                let o = ip.octets();
                format!("{}.{}.{}.0/24", o[0], o[1], o[2])
            })
            .unwrap_or_else(|| "LAN".into());
        self.rt.spawn(async move {
            let results = active_lan_scan(node, 53318).await;
            let _ = tx.send(UiMsg::ScanFinished { results, subnet });
            ctx.request_repaint();
        });
    }

    fn selected_peer(&self) -> Option<PeerEntry> {
        let target = self.selected_addr?;
        self.all_peers().into_iter().find(|p| p.addr == target)
    }

    fn notify_desktop(&self, title: &str, body: &str) {
        if !self.startup_done {
            return;
        }
        let short: String = body.chars().take(140).collect();
        let _ = Command::new("notify-send")
            .args(["-a", "lanquic", "-i", "lanquic", title, &short])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }

    fn poll_inbox_file(&mut self) {
        let path = self.inbox_dir.join("messages.jsonl");
        let Ok(meta) = fs::metadata(&path) else {
            return;
        };
        if meta.len() == self.last_inbox_size && self.startup_done {
            return;
        }
        self.last_inbox_size = meta.len();
        let Ok(f) = File::open(&path) else {
            return;
        };
        for line in BufReader::new(f).lines().map_while(std::result::Result::ok) {
            if let Ok(ev) = serde_json::from_str::<NodeEvent>(line.trim()) {
                self.ingest_node_event(ev);
            }
        }
    }

    fn ingest_node_event(&mut self, ev: NodeEvent) {
        match ev {
            NodeEvent::MessageReceived {
                msg_id,
                from_alias,
                kind,
                payload,
                ts_ms,
                ..
            } => {
                // Route all AgentJson traffic strictly to the isolated Agents channel.
                if matches!(kind, MessageKind::AgentJson) {
                    if self.agent_seen_ids.contains(&msg_id) {
                        return;
                    }
                    let env = AgentEnvelope::parse_or_wrap(&payload);
                    let quiet = env.is_quiet();
                    let title = env.title.clone();
                    let summary = env.summary.clone();
                    self.push_agent_item(
                        AgentFeedItem {
                            id: msg_id,
                            outgoing: false,
                            peer: from_alias.clone(),
                            env,
                            ts_ms: if ts_ms > 0 { ts_ms } else { now_ms() },
                        },
                        self.startup_done,
                    );
                    if self.startup_done && !quiet {
                        self.notify_desktop(&format!("Agent [{from_alias}]: {title}"), &summary);
                    }
                    return;
                }
                if self.seen_ids.contains(&msg_id) {
                    return;
                }
                let item = FeedItem::ChatRx {
                    id: msg_id,
                    from: from_alias.clone(),
                    text: payload.clone(),
                    is_json: false,
                    ts_ms: if ts_ms > 0 { ts_ms } else { now_ms() },
                };
                self.push_item(item, self.startup_done);
                if self.startup_done {
                    let active_alias = self.selected_peer().map(|p| p.alias);
                    if active_alias.as_deref() != Some(from_alias.as_str()) {
                        *self.unread.entry(from_alias.clone()).or_insert(0) += 1;
                    }
                    // Phase 3: apply incoming clipboard sync messages from opted-in peers.
                    if let Some(clip_text) = payload.strip_prefix("[Clip] ") {
                        let peer_synced = self
                            .all_peers()
                            .into_iter()
                            .any(|p| p.alias == from_alias && self.clip_sync_peers.contains(&p.addr));
                        if peer_synced {
                            self.last_rx_clip_hash = Some(*blake3::hash(clip_text.as_bytes()).as_bytes());
                            write_clipboard_text(clip_text);
                        }
                    }
                    self.notify_desktop(&format!("Message from {from_alias}"), &payload);
                }
            }
            NodeEvent::FileProgress {
                file_name,
                direction,
                done_bytes,
                total_bytes,
                mb_per_sec,
                ..
            } => {
                let ratio = if total_bytes == 0 {
                    1.0
                } else {
                    (done_bytes as f32 / total_bytes as f32).clamp(0.0, 1.0)
                };
                self.progress = Some(ActiveProgress {
                    label: format!(
                        "{} {}",
                        if direction == "tx" {
                            "Sending"
                        } else {
                            "Receiving"
                        },
                        file_name
                    ),
                    ratio,
                    mb_per_sec,
                    done_bytes,
                    total_bytes,
                });
            }
            NodeEvent::FileCompleted {
                transfer_id,
                file_name,
                direction,
                total_bytes,
                chunks_skipped,
                total_chunks,
                elapsed_ms,
                saved_path,
                blake3_hex,
            } => {
                let key = format!("{direction}:{transfer_id}");
                if self.seen_ids.contains(&key) {
                    return;
                }
                self.progress = None;
                if direction == "tx" {
                    self.cancel_flag = None;
                    self.active_tx = None;
                    if self
                        .resumable_tx
                        .as_ref()
                        .is_some_and(|r| r.file_name == file_name)
                    {
                        self.resumable_tx = None;
                    }
                }
                let mb_per_sec =
                    (total_bytes as f64 / 1_000_000.0) / (elapsed_ms / 1000.0).max(1e-6);
                let outgoing = direction == "tx";
                let item = FeedItem::FileDone {
                    id: key,
                    outgoing,
                    file_name: file_name.clone(),
                    bytes: total_bytes,
                    mb_per_sec,
                    skipped: chunks_skipped,
                    total_chunks,
                    blake3_short: blake3_hex.chars().take(12).collect(),
                    saved_path,
                    ts_ms: now_ms(),
                };
                self.push_item(item, true);
                if self.startup_done && !outgoing {
                    self.notify_desktop(
                        "File received",
                        &format!("{file_name} ({})", fmt_bytes(total_bytes)),
                    );
                }
            }
            NodeEvent::System { text } => {
                let id = format!("sys-{}", now_ms());
                self.push_item(
                    FeedItem::Notice {
                        id,
                        text,
                        ts_ms: now_ms(),
                    },
                    false,
                );
            }
        }
    }

    fn drain_ui_msgs(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                UiMsg::Peers(list) => {
                    self.peers = list;
                    if self.selected_addr.is_none() {
                        if let Some(first) = self.peers.first().or_else(|| self.favorites.first()) {
                            self.selected_addr = Some(first.addr);
                        }
                    }
                }
                UiMsg::ScanFinished { results, subnet } => {
                    self.scanning = false;
                    let count = results.len();
                    let mut list = Vec::with_capacity(count);
                    for (entry, rtt_opt) in results {
                        if let Some(rtt) = rtt_opt {
                            self.rtts.insert(entry.addr, rtt);
                        }
                        list.push(entry);
                    }
                    if !list.is_empty() {
                        self.peers = list;
                        if self.selected_addr.is_none() {
                            self.selected_addr = Some(self.peers[0].addr);
                        }
                    }
                    self.scan_status = Some(format!(
                        "Found {count} device{} on {subnet}",
                        if count == 1 { "" } else { "s" }
                    ));
                }
                UiMsg::PingOk {
                    addr,
                    median_ms,
                    alias,
                } => {
                    self.rtts.insert(addr, median_ms);
                    self.push_item(
                        FeedItem::Notice {
                            id: format!("ping-{}", now_ms()),
                            text: format!("{alias} responded in {median_ms:.2} ms"),
                            ts_ms: now_ms(),
                        },
                        false,
                    );
                }
                UiMsg::MsgSent {
                    id,
                    to_alias,
                    text,
                    rtt_ms,
                } => {
                    self.push_item(
                        FeedItem::ChatTx {
                            id,
                            to_alias,
                            text,
                            ts_ms: now_ms(),
                            rtt_ms: Some(rtt_ms),
                        },
                        true,
                    );
                    if let Some(addr) = self.selected_addr {
                        self.rtts.insert(addr, rtt_ms);
                    }
                }
                UiMsg::Progress(p) => self.progress = Some(p),
                UiMsg::TransferInterrupted {
                    addr,
                    path,
                    name,
                    reason,
                } => {
                    self.progress = None;
                    self.cancel_flag = None;
                    self.active_tx = None;
                    self.resumable_tx = Some(ResumableTransfer {
                        addr,
                        path,
                        file_name: name.clone(),
                        reason: reason.clone(),
                    });
                    self.push_item(
                        FeedItem::Notice {
                            id: format!("int-{}", now_ms()),
                            text: format!("{name}: {reason}"),
                            ts_ms: now_ms(),
                        },
                        false,
                    );
                }
                UiMsg::TransferFinished => {
                    self.progress = None;
                    self.cancel_flag = None;
                    self.active_tx = None;
                }
                UiMsg::ClipChangedText { hash, text } => {
                    if self.last_clip_hash == Some(hash) || self.last_rx_clip_hash == Some(hash) {
                        continue;
                    }
                    self.last_clip_hash = Some(hash);
                    let targets: Vec<PeerEntry> = self
                        .all_peers()
                        .into_iter()
                        .filter(|p| self.clip_sync_peers.contains(&p.addr))
                        .collect();
                    let payload = format!("[Clip] {text}");
                    for peer in targets {
                        self.send_text_to(peer.addr, peer.alias, payload.clone(), ctx);
                    }
                }
                UiMsg::ClipChangedPng { hash, bytes } => {
                    if self.last_clip_hash == Some(hash) || self.last_rx_clip_hash == Some(hash) {
                        continue;
                    }
                    self.last_clip_hash = Some(hash);
                    let stage = self.inbox_dir.join(".clipboard");
                    if fs::create_dir_all(&stage).is_ok() {
                        let ts = Local::now().format("%Y%m%d_%H%M%S");
                        let file_path = stage.join(format!("clip_{ts}.png"));
                        if fs::write(&file_path, &bytes).is_ok() {
                            let targets: Vec<SocketAddr> =
                                self.clip_sync_peers.iter().copied().collect();
                            for addr in targets {
                                self.send_paths_to(addr, vec![file_path.clone()], ctx);
                            }
                        }
                    }
                }
                UiMsg::ShowWindow => {
                    ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                }
                UiMsg::QuitApp => {
                    self.really_quit = true;
                    self.quit_flag.store(true, Ordering::SeqCst);
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                UiMsg::TrayReady(ok) => {
                    self.tray_active = ok;
                }
                UiMsg::ClipSeedHash(h) => {
                    self.last_clip_hash = h;
                }
                UiMsg::PastePng(bytes) => {
                    if let Some(peer) = self.selected_peer() {
                        let stage = self.inbox_dir.join(".clipboard");
                        if fs::create_dir_all(&stage).is_ok() {
                            let ts = Local::now().format("%Y%m%d_%H%M%S");
                            let file_path = stage.join(format!("screenshot_{ts}.png"));
                            if fs::write(&file_path, &bytes).is_ok() {
                                self.send_paths_to(peer.addr, vec![file_path], ctx);
                            }
                        }
                    }
                }
                UiMsg::PasteText(t) => {
                    if !t.trim().is_empty() {
                        self.msg_input.push_str(&t);
                    }
                }
                UiMsg::PickedInboxDir(dir) => {
                    if let Some(draft) = self.settings_draft.as_mut() {
                        draft.inbox_dir = dir;
                    }
                }
                UiMsg::AgentSent {
                    id,
                    to_alias,
                    env,
                    rtt_ms,
                } => {
                    if env.msg_type == AgentMsgType::ApprovalDecision {
                        if let (Some(rt), Some(ok)) = (&env.reply_to, env.approved) {
                            self.decided_tasks.insert(rt.clone(), ok);
                        }
                    }
                    self.push_agent_item(
                        AgentFeedItem {
                            id,
                            outgoing: true,
                            peer: to_alias,
                            env,
                            ts_ms: now_ms(),
                        },
                        true,
                    );
                    if let Some(addr) = self.selected_addr {
                        self.rtts.insert(addr, rtt_ms);
                    }
                }
                UiMsg::PeerCaps { addr, caps } => {
                    self.peer_caps.insert(addr, caps);
                }
                UiMsg::NodeEv(ev) => self.ingest_node_event(ev),
                UiMsg::Notice(text) => self.push_item(
                    FeedItem::Notice {
                        id: format!("notice-{}", now_ms()),
                        text,
                        ts_ms: now_ms(),
                    },
                    false,
                ),
                UiMsg::Error(e) => {
                    self.progress = None;
                    self.cancel_flag = None;
                    self.active_tx = None;
                    self.push_item(
                        FeedItem::Notice {
                            id: format!("err-{}", now_ms()),
                            text: format!("Error: {e}"),
                            ts_ms: now_ms(),
                        },
                        false,
                    );
                }
            }
        }
    }

    fn send_text_to(&mut self, addr: SocketAddr, to_alias: String, text: String, ctx: &egui::Context) {
        let node = self.node.clone();
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        self.rt.spawn(async move {
            match node.send_message(addr, MessageKind::Chat, text.clone()).await {
                Ok((rtt, ack)) => {
                    let _ = tx.send(UiMsg::MsgSent {
                        id: ack.msg_id,
                        to_alias,
                        text,
                        rtt_ms: rtt.as_secs_f64() * 1000.0,
                    });
                }
                Err(e) => {
                    let _ = tx.send(UiMsg::Error(e.to_string()));
                }
            }
            ctx.request_repaint();
        });
    }

    fn send_chat(&mut self, ctx: &egui::Context) {
        let raw = self.msg_input.trim().to_string();
        if raw.is_empty() {
            return;
        }
        let Some(peer) = self.selected_peer() else {
            let _ = self.tx.send(UiMsg::Notice("Select a nearby device first.".into()));
            return;
        };
        let text = if let Some(rt) = self.reply_to.take() {
            format!("> [{}] {}\n\n{}", rt.sender, rt.snippet, raw)
        } else {
            raw
        };
        self.msg_input.clear();
        self.send_text_to(peer.addr, peer.alias, text, ctx);
    }

    fn paste_clipboard_action(&mut self, ctx: &egui::Context) {
        if self.selected_peer().is_none() {
            let _ = self.tx.send(UiMsg::Notice("Select a nearby device first.".into()));
            return;
        }
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            if let Some((_, bytes)) = read_clipboard_png() {
                let _ = tx.send(UiMsg::PastePng(bytes));
                ctx.request_repaint();
                return;
            }
            if let Some((_, text)) = read_clipboard_text() {
                let _ = tx.send(UiMsg::PasteText(text));
                ctx.request_repaint();
            }
        });
    }

    fn ping_selected(&mut self, ctx: &egui::Context) {
        let Some(addr) = self.selected_addr else {
            return;
        };
        let node = self.node.clone();
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        self.rt.spawn(async move {
            let mut samples = Vec::new();
            let mut alias = String::new();
            for seq in 0..5 {
                match node.ping(addr, seq).await {
                    Ok((rtt, resp)) => {
                        alias = resp.server_alias;
                        samples.push(rtt.as_secs_f64() * 1000.0);
                    }
                    Err(e) => {
                        let _ = tx.send(UiMsg::Error(e.to_string()));
                        ctx.request_repaint();
                        return;
                    }
                }
            }
            samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let med = samples[samples.len() / 2];
            let _ = tx.send(UiMsg::PingOk {
                addr,
                median_ms: med,
                alias,
            });
            ctx.request_repaint();
        });
    }

    fn send_paths_to(&mut self, addr: SocketAddr, paths: Vec<PathBuf>, ctx: &egui::Context) {
        if paths.is_empty() {
            return;
        }
        let lanes = self.lanes;
        let node = self.node.clone();
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel_flag = Some(cancel.clone());
        let first_name = paths[0]
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file")
            .to_string();
        self.active_tx = Some((addr, paths[0].clone(), first_name));
        self.resumable_tx = None;

        self.rt.spawn(async move {
            for p in paths {
                let name = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file")
                    .to_string();
                let total_bytes = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                let _ = tx.send(UiMsg::Progress(ActiveProgress {
                    label: format!("Sending {name}"),
                    ratio: 0.02,
                    mb_per_sec: 0.0,
                    done_bytes: 0,
                    total_bytes,
                }));
                ctx.request_repaint();
                match node.send_path_cancellable(addr, &p, lanes, cancel.clone()).await {
                    Ok(_) => {}
                    Err(e) => {
                        let msg = e.to_string();
                        let reason = if cancel.load(Ordering::Relaxed) || msg.contains("cancelled") {
                            "Paused / cancelled".into()
                        } else {
                            msg
                        };
                        let _ = tx.send(UiMsg::TransferInterrupted {
                            addr,
                            path: p,
                            name,
                            reason,
                        });
                        ctx.request_repaint();
                        return;
                    }
                }
                ctx.request_repaint();
            }
            let _ = tx.send(UiMsg::TransferFinished);
            ctx.request_repaint();
        });
    }

    fn pick_with_zenity(&mut self, folder: bool, ctx: &egui::Context) {
        let Some(addr) = self.selected_addr else {
            let _ = self.tx.send(UiMsg::Notice("Select a nearby device first.".into()));
            return;
        };
        let lanes = self.lanes;
        let node = self.node.clone();
        let rt = self.rt.clone();
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel_flag = Some(cancel.clone());
        std::thread::spawn(move || {
            let mut cmd = Command::new("zenity");
            cmd.arg("--file-selection");
            if folder {
                cmd.args(["--directory", "--title=Choose folder to send"]);
            } else {
                cmd.args([
                    "--multiple",
                    "--separator=\n",
                    "--title=Choose files to send",
                ]);
            }
            let Ok(out) = cmd.output() else {
                let _ = tx.send(UiMsg::Error("zenity file dialog unavailable".into()));
                return;
            };
            if !out.status.success() {
                let _ = tx.send(UiMsg::TransferFinished);
                return;
            }
            let paths: Vec<PathBuf> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty())
                .map(PathBuf::from)
                .collect();
            for p in paths {
                let name = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file")
                    .to_string();
                let total_bytes = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                let _ = tx.send(UiMsg::Progress(ActiveProgress {
                    label: format!("Sending {name}"),
                    ratio: 0.02,
                    mb_per_sec: 0.0,
                    done_bytes: 0,
                    total_bytes,
                }));
                let node_c = node.clone();
                let tx_c = tx.clone();
                let ctx_c = ctx.clone();
                let cancel_c = cancel.clone();
                rt.spawn(async move {
                    if let Err(e) = node_c
                        .send_path_cancellable(addr, &p, lanes, cancel_c.clone())
                        .await
                    {
                        let reason = if cancel_c.load(Ordering::Relaxed)
                            || e.to_string().contains("cancelled")
                        {
                            "Paused / cancelled".into()
                        } else {
                            e.to_string()
                        };
                        let _ = tx_c.send(UiMsg::TransferInterrupted {
                            addr,
                            path: p,
                            name,
                            reason,
                        });
                    }
                    ctx_c.request_repaint();
                });
            }
        });
    }

    fn get_or_load_thumb(&mut self, ctx: &egui::Context, path: &Path) -> Option<egui::TextureHandle> {
        let key = path.display().to_string();
        if let Some(cached) = self.thumbs.get(&key) {
            return cached.clone();
        }
        if self.thumbs.len() >= 64 {
            self.thumbs.clear();
        }
        let ok_size = fs::metadata(path)
            .map(|m| m.is_file() && m.len() > 0 && m.len() <= 15 * 1024 * 1024)
            .unwrap_or(false);
        let tex = if ok_size {
            image::open(path).ok().map(|img| {
                let thumb = img.thumbnail(320, 220).into_rgba8();
                let size = [thumb.width() as usize, thumb.height() as usize];
                let color = egui::ColorImage::from_rgba_unmultiplied(size, &thumb);
                ctx.load_texture(format!("thumb:{key}"), color, egui::TextureOptions::LINEAR)
            })
        } else {
            None
        };
        self.thumbs.insert(key, tex.clone());
        tex
    }

    fn maybe_poll_clipboard(&mut self, ctx: &egui::Context) {
        if self.clip_sync_peers.is_empty()
            || self.last_clip_poll.elapsed() < Duration::from_millis(1200)
            || self.clip_poll_busy.load(Ordering::Relaxed)
        {
            return;
        }
        self.last_clip_poll = Instant::now();
        self.clip_poll_busy.store(true, Ordering::Relaxed);
        let busy = self.clip_poll_busy.clone();
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            if let Some((hash, bytes)) = read_clipboard_png() {
                let _ = tx.send(UiMsg::ClipChangedPng { hash, bytes });
                ctx.request_repaint();
            } else if let Some((hash, text)) = read_clipboard_text() {
                let _ = tx.send(UiMsg::ClipChangedText { hash, text });
                ctx.request_repaint();
            }
            busy.store(false, Ordering::Relaxed);
        });
    }

    fn toggle_clip_sync(&mut self, addr: SocketAddr) {
        if !self.clip_sync_peers.remove(&addr) {
            self.clip_sync_peers.insert(addr);
            // Seed current clipboard hash off the UI thread so existing content isn't sent immediately.
            let tx = self.tx.clone();
            std::thread::spawn(move || {
                let h = read_clipboard_png()
                    .map(|(h, _)| h)
                    .or_else(|| read_clipboard_text().map(|(h, _)| h));
                let _ = tx.send(UiMsg::ClipSeedHash(h));
            });
        }
    }

    fn open_settings(&mut self) {
        self.settings_draft = Some(SettingsDraft {
            alias: self.alias.clone(),
            token: self.token.clone(),
            show_token: false,
            lanes: self.lanes,
            inbox_dir: self.inbox_dir.display().to_string(),
            minimize_to_tray: self.minimize_to_tray,
        });
        self.settings_open = true;
    }

    fn apply_settings(&mut self, draft: SettingsDraft, ctx: &egui::Context) {
        let alias = if draft.alias.trim().is_empty() {
            default_alias()
        } else {
            draft.alias.trim().to_string()
        };
        let token = if draft.token.trim().is_empty() {
            "lanquic-wifi".to_string()
        } else {
            draft.token.trim().to_string()
        };
        let lanes = draft.lanes.clamp(1, 8);
        let inbox_path = if draft.inbox_dir.trim().is_empty() {
            default_inbox()
        } else {
            PathBuf::from(draft.inbox_dir.trim())
        };
        let new_settings = GuiSettings {
            alias: alias.clone(),
            token: token.clone(),
            lanes,
            inbox_dir: inbox_path.display().to_string(),
            minimize_to_tray: draft.minimize_to_tray,
        };
        save_settings(&new_settings);

        let restart_node = alias != self.alias || token != self.token || inbox_path != self.inbox_dir;
        self.alias = alias.clone();
        self.token = token.clone();
        self.lanes = lanes;
        self.inbox_dir = inbox_path.clone();
        self.minimize_to_tray = draft.minimize_to_tray;
        if let Ok(mut guard) = self.token_shared.lock() {
            *guard = token.clone();
        }

        if restart_node {
            if let Some(h) = self.node_ev_task.take() {
                h.abort();
            }
            if let Ok(identity) = Identity::load_or_create(&default_config_dir()) {
                let cfg = NodeConfig {
                    bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    alias: alias.clone(),
                    token: token.clone(),
                    inbox_dir: inbox_path,
                    identity,
                    enable_discovery: false,
                };
                match self.rt.block_on(LanNode::start(cfg)) {
                    Ok(new_node) => {
                        self.node.shutdown();
                        let new_arc = Arc::new(new_node);
                        self.node_ev_task = Some(spawn_node_event_forwarder(
                            &self.rt,
                            &new_arc,
                            self.tx.clone(),
                            ctx.clone(),
                        ));
                        self.node = new_arc;
                        self.last_inbox_size = 0;
                        self.push_item(
                            FeedItem::Notice {
                                id: format!("cfg-{}", now_ms()),
                                text: format!("Settings applied ({alias}, {lanes} lanes)."),
                                ts_ms: now_ms(),
                            },
                            false,
                        );
                    }
                    Err(e) => {
                        self.push_item(
                            FeedItem::Notice {
                                id: format!("cfg-err-{}", now_ms()),
                                text: format!("Failed to restart node: {e}"),
                                ts_ms: now_ms(),
                            },
                            false,
                        );
                    }
                }
            }
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if !dropped.is_empty() {
            if let Some(addr) = self.selected_addr {
                self.send_paths_to(addr, dropped, ctx);
            } else {
                let _ = self.tx.send(UiMsg::Notice("Select a nearby device before dropping files.".into()));
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::Q)) {
            self.really_quit = true;
            self.quit_flag.store(true, Ordering::SeqCst);
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::F)) {
            self.search_open = !self.search_open;
            if !self.search_open {
                self.search_query.clear();
            }
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if self.settings_open {
                self.settings_open = false;
                self.settings_draft = None;
            } else if self.forward_modal.is_some() {
                self.forward_modal = None;
            } else if self.search_open {
                self.search_open = false;
                self.search_query.clear();
            } else if self.reply_to.is_some() {
                self.reply_to = None;
            }
        }
    }

    fn maybe_handle_screenshot(&mut self, ctx: &egui::Context) {
        if self.screenshot_path.is_none() {
            return;
        }
        self.frame_count += 1;
        if self.frame_count >= 25 && !self.screenshot_requested {
            self.screenshot_requested = true;
            ctx.send_viewport_cmd(ViewportCommand::Screenshot(Default::default()));
        }
        let img_opt = ctx.input(|i| {
            i.raw.events.iter().find_map(|ev| match ev {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });
        if let Some(img) = img_opt {
            if let Some(out) = self.screenshot_path.take() {
                let [w, h] = img.size;
                let mut rgba = Vec::with_capacity(w * h * 4);
                for px in &img.pixels {
                    rgba.extend_from_slice(&[px.r(), px.g(), px.b(), px.a()]);
                }
                let _ =
                    image::save_buffer(&out, &rgba, w as u32, h as u32, image::ColorType::Rgba8);
            }
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        ctx.request_repaint_after(Duration::from_millis(30));
    }

    fn draw_forward_modal(&mut self, ctx: &egui::Context) {
        let Some(payload) = self.forward_modal.clone() else {
            return;
        };
        let peers = self.all_peers();
        let mut close = false;
        let mut send_to: Option<PeerEntry> = None;

        egui::Window::new("Forward to device")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(320.0, 220.0))
            .frame(
                Frame::new()
                    .fill(BG_WHITE)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(16)),
            )
            .show(ctx, |ui| {
                let preview = match &payload {
                    ForwardPayload::Text { label, .. } => label.clone(),
                    ForwardPayload::File { file_name, .. } => format!("File: {file_name}"),
                };
                ui.label(RichText::new(preview).size(12.0).color(TEXT_MUTED));
                ui.add_space(10.0);
                if peers.is_empty() {
                    ui.label(RichText::new("No nearby devices available.").color(TEXT_LIGHT));
                } else {
                    for p in peers {
                        let btn = egui::Button::new(
                            RichText::new(format!("{}  ({})", p.alias, p.addr.ip()))
                                .size(13.0)
                                .color(TEXT_DARK),
                        )
                        .fill(BG_SUBTLE)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .corner_radius(CornerRadius::same(9))
                        .min_size(Vec2::new(ui.available_width(), 34.0));
                        if ui.add(btn).clicked() {
                            send_to = Some(p);
                            close = true;
                        }
                        ui.add_space(4.0);
                    }
                }
                ui.add_space(6.0);
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });

        if let Some(peer) = send_to {
            match payload {
                ForwardPayload::Text { text, .. } => {
                    let fwd = format!("↳ Forwarded:\n{text}");
                    self.send_text_to(peer.addr, peer.alias, fwd, ctx);
                }
                ForwardPayload::File { path, .. } => {
                    self.send_paths_to(peer.addr, vec![path], ctx);
                }
            }
        }
        if close {
            self.forward_modal = None;
        }
    }

    fn draw_settings_modal(&mut self, ctx: &egui::Context) {
        if !self.settings_open {
            return;
        }
        let Some(mut draft) = self.settings_draft.take() else {
            self.settings_open = false;
            return;
        };
        let mut close = false;
        let mut save = false;

        egui::Window::new("Settings")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(380.0, 290.0))
            .frame(
                Frame::new()
                    .fill(BG_WHITE)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(18)),
            )
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;

                ui.label(RichText::new("Device alias").size(11.5).color(TEXT_MUTED));
                ui.add(
                    egui::TextEdit::singleline(&mut draft.alias)
                        .desired_width(ui.available_width())
                        .margin(Margin::symmetric(9, 6)),
                );

                ui.label(RichText::new("Room code / pairing token").size(11.5).color(TEXT_MUTED));
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut draft.token)
                            .password(!draft.show_token)
                            .desired_width(ui.available_width() - 62.0)
                            .margin(Margin::symmetric(9, 6)),
                    );
                    if ui
                        .button(if draft.show_token { "Hide" } else { "Show" })
                        .clicked()
                    {
                        draft.show_token = !draft.show_token;
                    }
                });

                ui.horizontal(|ui| {
                    ui.label(RichText::new("Default parallel lanes").size(11.5).color(TEXT_MUTED));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        egui::ComboBox::from_id_salt("settings_lanes")
                            .selected_text(format!("{} lanes", draft.lanes))
                            .width(96.0)
                            .show_ui(ui, |ui| {
                                for n in [1, 2, 4, 8] {
                                    ui.selectable_value(&mut draft.lanes, n, format!("{n} lanes"));
                                }
                            });
                    });
                });

                ui.label(RichText::new("Inbox folder").size(11.5).color(TEXT_MUTED));
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut draft.inbox_dir)
                            .desired_width(ui.available_width() - 78.0)
                            .margin(Margin::symmetric(9, 6)),
                    );
                    if ui.button("Browse…").clicked() {
                        let tx = self.tx.clone();
                        let ctx = ctx.clone();
                        std::thread::spawn(move || {
                            if let Ok(out) = Command::new("zenity")
                                .args(["--file-selection", "--directory", "--title=Select inbox folder"])
                                .output()
                            {
                                if out.status.success() {
                                    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                                    if !p.is_empty() {
                                        let _ = tx.send(UiMsg::PickedInboxDir(p));
                                        ctx.request_repaint();
                                    }
                                }
                            }
                        });
                    }
                });

                ui.checkbox(&mut draft.minimize_to_tray, "Minimize to taskbar on close (off = quit)");

                ui.add_space(6.0);
                let mut do_quit = false;
                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                    let quit_btn = egui::Button::new(
                        RichText::new("Quit App").size(12.0).color(ROSE),
                    )
                    .fill(ROSE_SOFT)
                    .stroke(Stroke::new(1.0_f32, ROSE))
                    .corner_radius(CornerRadius::same(8))
                    .min_size(Vec2::new(76.0, 30.0));
                    if ui.add(quit_btn).clicked() {
                        do_quit = true;
                        close = true;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let save_btn = egui::Button::new(
                            RichText::new("Save & Apply")
                                .size(12.5)
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(TEAL)
                        .corner_radius(CornerRadius::same(8))
                        .min_size(Vec2::new(108.0, 30.0));
                        if ui.add(save_btn).clicked() {
                            save = true;
                            close = true;
                        }
                    });
                });
                if do_quit {
                    self.really_quit = true;
                    self.quit_flag.store(true, Ordering::SeqCst);
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            });

        if save {
            self.apply_settings(draft, ctx);
        } else if !close {
            self.settings_draft = Some(draft);
        }
        if close {
            self.settings_open = false;
            self.settings_draft = None;
        }
    }
}

impl eframe::App for LanQuicApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        BG_CANVAS.to_normalized_gamma_f32()
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_ui_msgs(ctx);
        if self.quit_flag.load(Ordering::SeqCst) {
            self.really_quit = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        if self.last_inbox_poll.elapsed() > Duration::from_millis(600) {
            self.last_inbox_poll = Instant::now();
            self.poll_inbox_file();
            self.poll_agent_bus_file();
        }
        self.maybe_poll_clipboard(ctx);
        self.handle_shortcuts(ctx);
        self.handle_dropped_files(ctx);
        self.maybe_handle_screenshot(ctx);

        // Phase 5: when user opts into minimize-on-close, minimize (NOT Visible(false),
        // which freezes Wayland event delivery and blocks Quit/re-open).
        if self.minimize_to_tray
            && self.tray_active
            && !self.really_quit
            && self.screenshot_path.is_none()
            && ctx.input(|i| i.viewport().close_requested())
        {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
        }

        let hovered_count = ctx.input(|i| i.raw.hovered_files.len());

        // LEFT SIDEBAR
        let sidebar_resp = egui::SidePanel::left("sidebar")
            .exact_width(256.0)
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(BG_WHITE)
                    .inner_margin(Margin::same(16))
                    .stroke(Stroke::NONE),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(34.0), egui::Sense::hover());
                    draw_brand_badge(ui.painter(), rect);
                    ui.add_space(2.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new("lanquic").size(16.5).strong().color(TEXT_DARK));
                        ui.label(RichText::new("Wi-Fi only").size(11.0).color(TEXT_MUTED));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        pill(ui, "Offline", GREEN, GREEN_SOFT);
                    });
                });

                ui.add_space(14.0);

                Frame::new()
                    .fill(BG_SUBTLE)
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.label(RichText::new(&self.alias).size(13.5).strong().color(TEXT_DARK));
                                ui.label(
                                    RichText::new(format!("{} · This PC", self.lan_ip))
                                        .size(11.2)
                                        .color(TEXT_MUTED),
                                );
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let cfg_btn = egui::Button::new(
                                    RichText::new("Settings").size(10.8).color(TEXT_MUTED),
                                )
                                .fill(BG_WHITE)
                                .stroke(Stroke::new(1.0_f32, BORDER))
                                .corner_radius(CornerRadius::same(7))
                                .min_size(Vec2::new(56.0, 24.0));
                                if ui.add(cfg_btn).clicked() {
                                    self.open_settings();
                                }
                            });
                        });
                    });

                ui.add_space(12.0);

                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    let w = (ui.available_width() - 8.0) / 3.0;
                    if tab_btn_badge(ui, "Chat", self.tab == Tab::Chat, w, 0) {
                        self.tab = Tab::Chat;
                    }
                    if tab_btn_badge(ui, "Agents", self.tab == Tab::Agents, w, self.agent_unread) {
                        self.tab = Tab::Agents;
                        self.agent_unread = 0;
                    }
                    if tab_btn_badge(ui, "Inbox", self.tab == Tab::Inbox, w, 0) {
                        self.tab = Tab::Inbox;
                    }
                });

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("NEARBY DEVICES").size(10.5).strong().color(TEXT_LIGHT));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let scan_lbl = if self.scanning { "Scanning…" } else { "Scan" };
                        let scan_btn = egui::Button::new(
                            RichText::new(scan_lbl)
                                .size(10.5)
                                .strong()
                                .color(if self.scanning { TEAL_DARK } else { TEAL }),
                        )
                        .fill(if self.scanning { TEAL_SOFT } else { BG_WHITE })
                        .stroke(Stroke::new(1.0_f32, TEAL_BORDER))
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(50.0, 22.0));
                        if ui.add(scan_btn).clicked() {
                            self.start_lan_scan(ctx);
                        }
                    });
                });

                if let Some(st) = &self.scan_status {
                    ui.label(RichText::new(st).size(10.2).color(TEXT_MUTED));
                }

                // Device filter box (LocalSend-style instant search)
                ui.add(
                    egui::TextEdit::singleline(&mut self.peer_filter)
                        .hint_text("Filter devices…")
                        .margin(Margin::symmetric(8, 5))
                        .desired_width(ui.available_width()),
                );
                ui.add_space(4.0);

                let filt = self.peer_filter.trim().to_lowercase();
                let peers: Vec<PeerEntry> = self
                    .all_peers()
                    .into_iter()
                    .filter(|p| {
                        filt.is_empty()
                            || p.alias.to_lowercase().contains(&filt)
                            || p.addr.to_string().contains(&filt)
                    })
                    .collect();

                let mut toggle_fav: Option<PeerEntry> = None;
                egui::ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
                    if peers.is_empty() {
                        draw_wifi_radar(ui, ctx, self.scanning);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new(if filt.is_empty() {
                                    "No devices found yet"
                                } else {
                                    "No matching devices"
                                })
                                .size(11.8)
                                .color(TEXT_MUTED),
                            );
                            if filt.is_empty() && ui.button("Scan Wi-Fi").clicked() {
                                self.start_lan_scan(ctx);
                            }
                        });
                    } else {
                        for p in peers {
                            let active = self.selected_addr == Some(p.addr);
                            let is_fav = self.is_favorite(p.addr);
                            let unread_cnt = self.unread.get(&p.alias).copied().unwrap_or(0);
                            let fill = if active { TEAL_SOFT } else { BG_WHITE };
                            let stroke = if active {
                                Stroke::new(1.2_f32, TEAL)
                            } else {
                                Stroke::new(1.0_f32, BORDER)
                            };
                            let resp = Frame::new()
                                .fill(fill)
                                .stroke(stroke)
                                .corner_radius(CornerRadius::same(11))
                                .inner_margin(Margin::symmetric(10, 8))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        let (dot, _) = ui.allocate_exact_size(
                                            Vec2::splat(8.0),
                                            egui::Sense::hover(),
                                        );
                                        ui.painter().circle_filled(dot.center(), 4.0, GREEN);
                                        ui.label(
                                            RichText::new(&p.alias)
                                                .size(13.2)
                                                .strong()
                                                .color(TEXT_DARK),
                                        );
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                let star_txt = if is_fav { "★" } else { "☆" };
                                                let star_col = if is_fav { AMBER } else { TEXT_LIGHT };
                                                if ui
                                                    .add(
                                                        egui::Button::new(
                                                            RichText::new(star_txt)
                                                                .size(12.5)
                                                                .color(star_col),
                                                        )
                                                        .fill(Color32::TRANSPARENT)
                                                        .stroke(Stroke::NONE)
                                                        .min_size(Vec2::splat(18.0)),
                                                    )
                                                    .on_hover_text("Pin favorite device")
                                                    .clicked()
                                                {
                                                    toggle_fav = Some(p.clone());
                                                }
                                                if unread_cnt > 0 {
                                                    pill(
                                                        ui,
                                                        &unread_cnt.to_string(),
                                                        Color32::WHITE,
                                                        TEAL,
                                                    );
                                                } else if let Some(rtt) = self.rtts.get(&p.addr) {
                                                    ui.label(
                                                        RichText::new(format!("{rtt:.1} ms"))
                                                            .size(10.2)
                                                            .color(TEAL),
                                                    );
                                                }
                                            },
                                        );
                                    });
                                    ui.label(
                                        RichText::new(format!("{}", p.addr.ip()))
                                            .size(11.1)
                                            .color(TEXT_MUTED),
                                    );
                                })
                                .response
                                .interact(egui::Sense::click());
                            if resp.clicked() {
                                self.selected_addr = Some(p.addr);
                                self.unread.remove(&p.alias);
                                self.tab = Tab::Chat;
                            }
                            ui.add_space(6.0);
                        }
                    }
                });
                if let Some(fav_peer) = toggle_fav {
                    self.toggle_favorite(fav_peer);
                }

                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    ui.horizontal(|ui| {
                        let edit = egui::TextEdit::singleline(&mut self.manual_input)
                            .hint_text("192.168.1.x")
                            .margin(Margin::symmetric(9, 6))
                            .desired_width(ui.available_width() - 68.0);
                        let enter = ui.add(edit).lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let add_btn =
                            egui::Button::new(RichText::new("Add").size(12.0).color(TEXT_DARK))
                                .fill(BG_SUBTLE)
                                .stroke(Stroke::new(1.0_f32, BORDER))
                                .corner_radius(CornerRadius::same(8))
                                .min_size(Vec2::new(48.0, 30.0));
                        if (ui.add(add_btn).clicked() || enter)
                            && !self.manual_input.trim().is_empty()
                        {
                            let mut s = self.manual_input.trim().to_string();
                            if !s.contains(':') {
                                s.push_str(":53318");
                            }
                            if let Ok(addr) = s.parse::<SocketAddr>() {
                                self.manual_peers.push(PeerEntry {
                                    alias: addr.ip().to_string(),
                                    device_id: "manual".into(),
                                    addr,
                                    last_seen_ms: 0,
                                });
                                self.selected_addr = Some(addr);
                                self.manual_input.clear();
                            }
                        }
                    });
                    ui.label(RichText::new("Add by IP").size(11.0).color(TEXT_LIGHT));
                });
            });

        // Crisp 1px hairline divider
        let sr = sidebar_resp.response.rect;
        ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::new("sidebar_hairline"),
        ))
        .line_segment(
            [
                egui::pos2(sr.right(), sr.top()),
                egui::pos2(sr.right(), sr.bottom()),
            ],
            Stroke::new(1.0_f32, BORDER),
        );

        // MAIN WORKSPACE
        let central = egui::CentralPanel::default()
            .frame(Frame::new().fill(BG_CANVAS).inner_margin(Margin::symmetric(20, 14)))
            .show(ctx, |ui| match self.tab {
                Tab::Chat => self.draw_chat_tab(ui, ctx),
                Tab::Agents => self.draw_agents_tab(ui, ctx),
                Tab::Inbox => self.draw_inbox_tab(ui, ctx),
            });

        // Full-window frosted drag-and-drop overlay
        if hovered_count > 0 {
            let rect = central.response.rect.shrink(14.0);
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("drop_overlay"),
            ));
            painter.rect_filled(
                rect,
                CornerRadius::same(16),
                Color32::from_rgba_unmultiplied(230, 247, 245, 232),
            );
            painter.rect_stroke(
                rect,
                CornerRadius::same(16),
                Stroke::new(2.0_f32, TEAL),
                egui::StrokeKind::Inside,
            );
            let peer_name = self
                .selected_peer()
                .map(|p| p.alias)
                .unwrap_or_else(|| "nearby PC".into());
            painter.text(
                rect.center() - Vec2::new(0.0, 12.0),
                egui::Align2::CENTER_CENTER,
                format!(
                    "Drop {hovered_count} item{} to send to {peer_name}",
                    if hovered_count == 1 { "" } else { "s" }
                ),
                FontId::proportional(20.0),
                TEAL_DARK,
            );
            painter.text(
                rect.center() + Vec2::new(0.0, 18.0),
                egui::Align2::CENTER_CENTER,
                "Encrypted QUIC over Wi-Fi · BLAKE3 verified · Zero internet",
                FontId::proportional(13.0),
                TEXT_MUTED,
            );
        }

        self.draw_forward_modal(ctx);
        self.draw_settings_modal(ctx);
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

impl LanQuicApp {
    fn draw_chat_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let peer = self.selected_peer();

        // Compact header bar
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                if let Some(p) = &peer {
                    ui.label(RichText::new(&p.alias).size(19.0).strong().color(TEXT_DARK));
                    ui.label(
                        RichText::new(format!("{} · QUIC encrypted · drop files anywhere", p.addr))
                            .size(11.5)
                            .color(TEXT_MUTED),
                    );
                } else {
                    ui.label(
                        RichText::new("Select a nearby device")
                            .size(19.0)
                            .strong()
                            .color(TEXT_DARK),
                    );
                    ui.label(
                        RichText::new("Open lanquic on another PC on the same Wi-Fi")
                            .size(11.5)
                            .color(TEXT_MUTED),
                    );
                }
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if small_header_btn(ui, "Ping", false).clicked() {
                    self.ping_selected(ctx);
                }
                if small_header_btn(ui, "Search", self.search_open).clicked() {
                    self.search_open = !self.search_open;
                    if !self.search_open {
                        self.search_query.clear();
                    }
                }
                if let Some(p) = &peer {
                    let sync_on = self.clip_sync_peers.contains(&p.addr);
                    if small_header_btn(ui, if sync_on { "Clip: On" } else { "Clip Sync" }, sync_on)
                        .on_hover_text("Live clipboard sync with this device (off by default)")
                        .clicked()
                    {
                        self.toggle_clip_sync(p.addr);
                    }
                }
                egui::ComboBox::from_id_salt("lanes")
                    .selected_text(format!("{} lanes", self.lanes))
                    .width(78.0)
                    .height(140.0)
                    .show_ui(ui, |ui| {
                        for n in [1, 2, 4, 8] {
                            ui.selectable_value(&mut self.lanes, n, format!("{n} lanes"));
                        }
                    });
            });
        });

        // Collapsible Ctrl+F search bar
        if self.search_open {
            ui.add_space(6.0);
            Frame::new()
                .fill(BG_WHITE)
                .stroke(Stroke::new(1.0_f32, TEAL_BORDER))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Find:").size(12.0).color(TEXT_MUTED));
                        let ed = egui::TextEdit::singleline(&mut self.search_query)
                            .hint_text("Search messages or filenames…")
                            .desired_width(ui.available_width() - 95.0);
                        ui.add(ed);
                        let q = self.search_query.trim().to_lowercase();
                        let count = self.feed.iter().filter(|i| i.matches_query(&q)).count();
                        ui.label(
                            RichText::new(format!("{count} hits"))
                                .size(11.0)
                                .color(TEXT_LIGHT),
                        );
                        if ui.button("×").clicked() {
                            self.search_open = false;
                            self.search_query.clear();
                        }
                    });
                });
        }

        // Compact active transfer bar with Cancel button
        if let Some(p) = &self.progress {
            ui.add_space(6.0);
            let mut do_cancel = false;
            Frame::new()
                .fill(TEAL_SOFT)
                .stroke(Stroke::new(1.0_f32, TEAL_BORDER))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(12, 7))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&p.label).size(12.0).strong().color(TEAL_DARK));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if self.cancel_flag.is_some() {
                                let cancel_btn = egui::Button::new(
                                    RichText::new("Cancel").size(10.8).strong().color(ROSE),
                                )
                                .fill(ROSE_SOFT)
                                .stroke(Stroke::new(1.0_f32, ROSE))
                                .corner_radius(CornerRadius::same(6))
                                .min_size(Vec2::new(54.0, 22.0));
                                if ui.add(cancel_btn).clicked() {
                                    do_cancel = true;
                                }
                            }
                            let stats = if p.total_bytes > 0 {
                                format!(
                                    "{} / {} · {:.0}% · {:.1} MB/s",
                                    fmt_bytes(p.done_bytes),
                                    fmt_bytes(p.total_bytes),
                                    p.ratio * 100.0,
                                    p.mb_per_sec
                                )
                            } else {
                                format!("{:.0}% · {:.1} MB/s", p.ratio * 100.0, p.mb_per_sec)
                            };
                            ui.label(RichText::new(stats).size(11.3).color(TEAL_DARK));
                        });
                    });
                    ui.add(
                        egui::ProgressBar::new(p.ratio)
                            .fill(TEAL)
                            .desired_height(6.0)
                            .corner_radius(CornerRadius::same(3)),
                    );
                });
            if do_cancel {
                if let Some(flag) = &self.cancel_flag {
                    flag.store(true, Ordering::Relaxed);
                }
            }
        } else if let Some(res) = self.resumable_tx.as_ref().map(|r| {
            (r.addr, r.path.clone(), r.file_name.clone(), r.reason.clone())
        }) {
            ui.add_space(6.0);
            let mut do_resume = false;
            let mut do_dismiss = false;
            Frame::new()
                .fill(AMBER_SOFT)
                .stroke(Stroke::new(1.0_f32, AMBER))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(12, 7))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("{}: {}", res.3, res.2))
                                .size(11.8)
                                .strong()
                                .color(AMBER),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("×").clicked() {
                                do_dismiss = true;
                            }
                            let resume_btn = egui::Button::new(
                                RichText::new("Resume")
                                    .size(11.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(TEAL)
                            .corner_radius(CornerRadius::same(6))
                            .min_size(Vec2::new(62.0, 22.0));
                            if ui.add(resume_btn).clicked() {
                                do_resume = true;
                            }
                        });
                    });
                });
            if do_resume {
                self.send_paths_to(res.0, vec![res.1], ctx);
            } else if do_dismiss {
                self.resumable_tx = None;
            }
        }

        ui.add_space(10.0);

        // Reserve bottom space for optional reply banner + action strip + composer
        let reply_h = if self.reply_to.is_some() { 42.0 } else { 0.0 };
        let bottom_h = 94.0 + reply_h;
        let feed_h = (ui.available_height() - bottom_h).max(160.0);

        let q_lower = self.search_query.trim().to_lowercase();
        let visible_items: Vec<FeedItem> = self
            .feed
            .iter()
            .filter(|i| i.matches_query(&q_lower))
            .cloned()
            .collect();

        let copied_id = self.copied_flash.as_ref().and_then(|(id, at)| {
            if at.elapsed() < Duration::from_secs(2) {
                Some(id.clone())
            } else {
                None
            }
        });

        let mut actions: Vec<BubbleAction> = Vec::new();
        let max_bubble_w = (ui.available_width() * 0.72).clamp(240.0, 540.0);

        // Preload inline thumbnails for visible image file cards (Phase 1).
        let mut item_thumbs: HashMap<String, egui::TextureHandle> = HashMap::new();
        for item in &visible_items {
            if let FeedItem::FileDone {
                id,
                file_name,
                saved_path: Some(p),
                ..
            } = item
            {
                if is_image_file(file_name) {
                    if let Some(tex) = self.get_or_load_thumb(ctx, Path::new(p)) {
                        item_thumbs.insert(id.clone(), tex);
                    }
                }
            }
        }

        Frame::new()
            .fill(Color32::TRANSPARENT)
            .show(ui, |ui| {
                ui.set_height(feed_h);
                ui.set_width(ui.available_width());
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if visible_items.is_empty() {
                            ui.add_space(40.0);
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new(if q_lower.is_empty() {
                                        "No messages yet. Say hi or drag a file anywhere onto this window."
                                    } else {
                                        "No matching messages found."
                                    })
                                    .size(13.0)
                                    .color(TEXT_LIGHT),
                                );
                            });
                        } else {
                            let mut last_day = String::new();
                            for item in &visible_items {
                                let day = format_day_label(item.ts_ms());
                                if day != last_day {
                                    last_day = day.clone();
                                    ui.add_space(6.0);
                                    ui.vertical_centered(|ui| {
                                        pill(ui, &day, TEXT_MUTED, Color32::from_rgb(233, 238, 245));
                                    });
                                    ui.add_space(6.0);
                                }
                                let expanded = self.expanded_ids.contains(item.id());
                                let is_copied = copied_id.as_deref() == Some(item.id());
                                let thumb = item_thumbs.get(item.id());
                                draw_whatsapp_item(
                                    ui,
                                    item,
                                    max_bubble_w,
                                    expanded,
                                    is_copied,
                                    thumb,
                                    &mut actions,
                                );
                                ui.add_space(8.0);
                            }
                        }
                    });
            });

        for act in actions {
            match act {
                BubbleAction::Copy { id, text } => {
                    ctx.copy_text(text);
                    self.copied_flash = Some((id, Instant::now()));
                }
                BubbleAction::Reply(rt) => {
                    self.reply_to = Some(rt);
                }
                BubbleAction::Forward(fwd) => {
                    self.forward_modal = Some(fwd);
                }
                BubbleAction::ToggleExpand(id) => {
                    if !self.expanded_ids.remove(&id) {
                        self.expanded_ids.insert(id);
                    }
                }
            }
        }

        // Optional Reply Quote Preview Banner
        if let Some(rt) = self.reply_to.clone() {
            ui.add_space(4.0);
            Frame::new()
                .fill(BG_WHITE)
                .stroke(Stroke::new(1.0_f32, TEAL_BORDER))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Replying to {}", rt.sender))
                                .size(11.0)
                                .strong()
                                .color(TEAL),
                        );
                        ui.label(RichText::new(&rt.snippet).size(11.5).color(TEXT_MUTED));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("×").clicked() {
                                self.reply_to = None;
                            }
                        });
                    });
                });
        }

        ui.add_space(6.0);

        // Sleek quick-action strip above composer
        ui.horizontal(|ui| {
            if quick_chip(ui, "+ File").clicked() {
                self.pick_with_zenity(false, ctx);
            }
            if quick_chip(ui, "+ Folder").clicked() {
                self.pick_with_zenity(true, ctx);
            }
            if quick_chip(ui, "Paste Clip").clicked() {
                self.paste_clipboard_action(ctx);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new("Enter send · Shift+Enter newline · Ctrl+F search")
                        .size(10.5)
                        .color(TEXT_LIGHT),
                );
            });
        });

        ui.add_space(5.0);

        // Smart multi-line composer
        Frame::new()
            .fill(BG_WHITE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let input_w = ui.available_width() - 86.0;
                    let edit = egui::TextEdit::multiline(&mut self.msg_input)
                        .hint_text("Write a message…")
                        .desired_rows(1)
                        .desired_width(input_w)
                        .frame(false);
                    let resp = ui.add(edit);

                    // Enter sends; Shift+Enter inserts newline.
                    let send_key = resp.has_focus()
                        && ui.input_mut(|i| {
                            if i.key_pressed(egui::Key::Enter) && !i.modifiers.shift {
                                // Remove the trailing newline inserted by TextEdit if present.
                                true
                            } else {
                                false
                            }
                        });

                    let send_btn = egui::Button::new(
                        RichText::new("Send").size(13.0).strong().color(Color32::WHITE),
                    )
                    .fill(TEAL)
                    .corner_radius(CornerRadius::same(9))
                    .min_size(Vec2::new(76.0, 34.0));

                    if ui.add(send_btn).clicked() || send_key {
                        if self.msg_input.trim().is_empty() {
                            self.msg_input.clear();
                        } else {
                            self.send_chat(ctx);
                        }
                        resp.request_focus();
                    }
                });
            });
    }

    fn draw_inbox_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Inbox").size(19.0).strong().color(TEXT_DARK));
                ui.label(
                    RichText::new(self.inbox_dir.display().to_string())
                        .size(11.5)
                        .color(TEXT_MUTED),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if small_header_btn(ui, "Open Folder", false).clicked() {
                    let _ = Command::new("xdg-open").arg(&self.inbox_dir).spawn();
                }
            });
        });

        ui.add_space(12.0);
        let mut actions = Vec::new();
        let max_w = (ui.available_width() * 0.85).max(300.0);
        let files: Vec<FeedItem> = self
            .feed
            .iter()
            .filter(|i| matches!(i, FeedItem::FileDone { .. }))
            .cloned()
            .collect();
        let mut item_thumbs: HashMap<String, egui::TextureHandle> = HashMap::new();
        for item in &files {
            if let FeedItem::FileDone {
                id,
                file_name,
                saved_path: Some(p),
                ..
            } = item
            {
                if is_image_file(file_name) {
                    if let Some(tex) = self.get_or_load_thumb(ctx, Path::new(p)) {
                        item_thumbs.insert(id.clone(), tex);
                    }
                }
            }
        }
        Frame::new()
            .fill(BG_WHITE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_height(ui.available_height());
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if files.is_empty() {
                        ui.label(
                            RichText::new("Sent and received files will appear here.")
                                .color(TEXT_LIGHT),
                        );
                    } else {
                        for item in files.iter().rev() {
                            let thumb = item_thumbs.get(item.id());
                            draw_whatsapp_item(ui, item, max_w, true, false, thumb, &mut actions);
                            ui.add_space(8.0);
                        }
                    }
                });
            });
        for act in actions {
            if let BubbleAction::Forward(fwd) = act {
                self.forward_modal = Some(fwd);
            }
        }
    }

    fn draw_agents_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let peer = self.selected_peer();
        let peer_caps = peer.as_ref().and_then(|p| self.peer_caps.get(&p.addr)).cloned();

        // Compact header bar + live peer capability strip
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.label(
                    RichText::new(
                        peer.as_ref()
                            .map(|p| format!("Agents · {}", p.alias))
                            .unwrap_or_else(|| "Agent Coordination".into()),
                    )
                    .size(19.0)
                    .strong()
                    .color(TEXT_DARK),
                );
                let sub = if let Some(c) = &peer_caps {
                    format!(
                        "{} · {} · glibc {} · {:.1}/{:.1} GB free",
                        c.os, c.arch, c.glibc, c.free_disk_gb, c.total_disk_gb
                    )
                } else {
                    "Isolated agent_bus.jsonl · quiet notifications · typed envelopes".into()
                };
                ui.label(RichText::new(sub).size(11.3).color(TEXT_MUTED));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(p) = &peer {
                    if small_header_btn(ui, "Refresh Caps", false).clicked() {
                        self.refresh_peer_caps(p.addr, ctx);
                    }
                }
            });
        });

        ui.add_space(10.0);

        let bottom_h = 104.0;
        let feed_h = (ui.available_height() - bottom_h).max(160.0);
        let items = self.agent_feed.clone();
        let mut decisions: Vec<(String, String, bool)> = Vec::new(); // (task_id, peer_alias, approved)
        let mut toggle_json: Option<String> = None;
        let mut copy_json: Option<(String, String)> = None;

        Frame::new()
            .fill(Color32::TRANSPARENT)
            .show(ui, |ui| {
                ui.set_height(feed_h);
                ui.set_width(ui.available_width());
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if items.is_empty() {
                            ui.add_space(36.0);
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new(
                                        "No agent tasks yet. Use `lanquic agent ask` or send a structured task below.",
                                    )
                                    .size(12.5)
                                    .color(TEXT_LIGHT),
                                );
                            });
                        } else {
                            for item in &items {
                                let (fg, bg) = agent_badge_colors(item.env.msg_type);
                                let decided = self.decided_tasks.get(&item.env.task_id).copied();
                                let json_open = self.agent_expanded_json.contains(&item.id);
                                let border = if item.env.requires_approval && decided.is_none() && !item.outgoing {
                                    Stroke::new(1.3_f32, AMBER)
                                } else if item.outgoing {
                                    Stroke::new(1.0_f32, TEAL_BORDER)
                                } else {
                                    Stroke::new(1.0_f32, BORDER)
                                };

                                Frame::new()
                                    .fill(BG_WHITE)
                                    .stroke(border)
                                    .corner_radius(CornerRadius::same(12))
                                    .inner_margin(Margin::symmetric(14, 10))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            pill(ui, item.env.msg_type.label(), fg, bg);
                                            ui.label(
                                                RichText::new(if item.outgoing {
                                                    format!("to {}", item.peer)
                                                } else {
                                                    format!("from {}", item.peer)
                                                })
                                                .size(11.0)
                                                .strong()
                                                .color(TEXT_MUTED),
                                            );
                                            ui.label(
                                                RichText::new(format!("{} · {}", item.env.task_id, format_time(item.ts_ms)))
                                                    .size(10.2)
                                                    .monospace()
                                                    .color(TEXT_LIGHT),
                                            );
                                        });

                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(&item.env.title)
                                                .size(13.5)
                                                .strong()
                                                .color(TEXT_DARK),
                                        );
                                        if !item.env.summary.is_empty() {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&item.env.summary)
                                                        .size(12.2)
                                                        .color(TEXT_MUTED),
                                                )
                                                .wrap(),
                                            );
                                        }

                                        // Attached handoff files
                                        if !item.env.files.is_empty() {
                                            ui.add_space(6.0);
                                            for hf in &item.env.files {
                                                ui.horizontal(|ui| {
                                                    pill(ui, "FILE", BLUE, BLUE_SOFT);
                                                    ui.label(
                                                        RichText::new(format!(
                                                            "{} · {} · blake3:{}",
                                                            hf.file_name,
                                                            fmt_bytes(hf.bytes),
                                                            hf.blake3_hex.chars().take(10).collect::<String>()
                                                        ))
                                                        .size(11.2)
                                                        .color(TEXT_DARK),
                                                    );
                                                    if let Some(sp) = &hf.saved_path {
                                                        let pb = PathBuf::from(sp);
                                                        if bubble_action_btn(ui, "Open") {
                                                            let _ = Command::new("xdg-open").arg(&pb).spawn();
                                                        }
                                                        if bubble_action_btn(ui, "Folder") {
                                                            if let Some(d) = pb.parent() {
                                                                let _ = Command::new("xdg-open").arg(d).spawn();
                                                            }
                                                        }
                                                    }
                                                });
                                            }
                                        }

                                        // Collapsible JSON payload
                                        if json_open {
                                            let pretty = serde_json::to_string_pretty(&item.env)
                                                .unwrap_or_default();
                                            ui.add_space(6.0);
                                            Frame::new()
                                                .fill(BG_CODE)
                                                .stroke(Stroke::new(1.0_f32, BORDER))
                                                .corner_radius(CornerRadius::same(7))
                                                .inner_margin(Margin::symmetric(9, 6))
                                                .show(ui, |ui| {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(pretty)
                                                                .size(11.0)
                                                                .monospace()
                                                                .color(TEXT_DARK),
                                                        )
                                                        .wrap(),
                                                    );
                                                });
                                        }

                                        ui.add_space(6.0);
                                        ui.horizontal(|ui| {
                                            // Human-in-the-loop Approve / Deny controls
                                            if item.env.requires_approval && !item.outgoing {
                                                match decided {
                                                    Some(true) => pill(ui, "Approved", GREEN, GREEN_SOFT),
                                                    Some(false) => pill(ui, "Denied", ROSE, ROSE_SOFT),
                                                    None => {
                                                        let app_btn = egui::Button::new(
                                                            RichText::new("Approve")
                                                                .size(11.5)
                                                                .strong()
                                                                .color(Color32::WHITE),
                                                        )
                                                        .fill(TEAL)
                                                        .corner_radius(CornerRadius::same(7))
                                                        .min_size(Vec2::new(72.0, 24.0));
                                                        if ui.add(app_btn).clicked() {
                                                            decisions.push((
                                                                item.env.task_id.clone(),
                                                                item.peer.clone(),
                                                                true,
                                                            ));
                                                        }
                                                        let deny_btn = egui::Button::new(
                                                            RichText::new("Deny")
                                                                .size(11.5)
                                                                .strong()
                                                                .color(ROSE),
                                                        )
                                                        .fill(ROSE_SOFT)
                                                        .stroke(Stroke::new(1.0_f32, ROSE))
                                                        .corner_radius(CornerRadius::same(7))
                                                        .min_size(Vec2::new(56.0, 24.0));
                                                        if ui.add(deny_btn).clicked() {
                                                            decisions.push((
                                                                item.env.task_id.clone(),
                                                                item.peer.clone(),
                                                                false,
                                                            ));
                                                        }
                                                    }
                                                }
                                            } else if let Some(ok) = item.env.approved {
                                                if ok {
                                                    pill(ui, "Approved", GREEN, GREEN_SOFT);
                                                } else {
                                                    pill(ui, "Denied", ROSE, ROSE_SOFT);
                                                }
                                            }

                                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                if bubble_action_btn(ui, "Copy JSON") {
                                                    let raw = serde_json::to_string_pretty(&item.env)
                                                        .unwrap_or_default();
                                                    copy_json = Some((item.id.clone(), raw));
                                                }
                                                if bubble_action_btn(
                                                    ui,
                                                    if json_open { "Hide JSON" } else { "JSON" },
                                                ) {
                                                    toggle_json = Some(item.id.clone());
                                                }
                                            });
                                        });
                                    });
                                ui.add_space(8.0);
                            }
                        }
                    });
            });

        if let Some(id) = toggle_json {
            if !self.agent_expanded_json.remove(&id) {
                self.agent_expanded_json.insert(id);
            }
        }
        if let Some((id, txt)) = copy_json {
            ctx.copy_text(txt);
            self.copied_flash = Some((id, Instant::now()));
        }
        for (task_id, peer_alias, approved) in decisions {
            let target = self
                .all_peers()
                .into_iter()
                .find(|p| p.alias == peer_alias)
                .or_else(|| self.selected_peer());
            if let Some(tp) = target {
                let mut resp = AgentEnvelope::new(
                    AgentMsgType::ApprovalDecision,
                    if approved { "Approved" } else { "Denied" },
                    format!(
                        "Human {} task {task_id}",
                        if approved { "approved" } else { "denied" }
                    ),
                );
                resp.reply_to = Some(task_id.clone());
                resp.approved = Some(approved);
                self.decided_tasks.insert(task_id, approved);
                self.send_agent_env(tp.addr, tp.alias, resp, ctx);
            }
        }

        ui.add_space(6.0);

        // Compact Agent Envelope Composer
        Frame::new()
            .fill(BG_WHITE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt("agent_kind")
                        .selected_text(self.agent_kind.label())
                        .width(96.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.agent_kind, AgentMsgType::Request, "REQUEST");
                            ui.selectable_value(
                                &mut self.agent_kind,
                                AgentMsgType::ApprovalRequest,
                                "APPROVAL",
                            );
                            ui.selectable_value(&mut self.agent_kind, AgentMsgType::Status, "STATUS");
                        });
                    ui.add(
                        egui::TextEdit::singleline(&mut self.agent_title)
                            .hint_text("Task title…")
                            .desired_width(ui.available_width() - 88.0)
                            .margin(Margin::symmetric(8, 5)),
                    );
                    let send_btn = egui::Button::new(
                        RichText::new("Send").size(12.5).strong().color(Color32::WHITE),
                    )
                    .fill(TEAL)
                    .corner_radius(CornerRadius::same(8))
                    .min_size(Vec2::new(72.0, 28.0));
                    if ui.add(send_btn).clicked() && !self.agent_title.trim().is_empty() {
                        if let Some(p) = peer.clone() {
                            let env = AgentEnvelope::new(
                                self.agent_kind,
                                self.agent_title.trim(),
                                self.agent_summary.trim(),
                            );
                            self.agent_title.clear();
                            self.agent_summary.clear();
                            self.send_agent_env(p.addr, p.alias, env, ctx);
                        } else {
                            let _ = self.tx.send(UiMsg::Notice("Select a nearby device first.".into()));
                        }
                    }
                });
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.agent_summary)
                        .hint_text("Short summary or instructions for the remote agent…")
                        .desired_width(ui.available_width())
                        .margin(Margin::symmetric(8, 4)),
                );
            });
    }
}

fn agent_badge_colors(kind: AgentMsgType) -> (Color32, Color32) {
    match kind {
        AgentMsgType::Request => (BLUE, BLUE_SOFT),
        AgentMsgType::Reply => (TEAL_DARK, TEAL_SOFT),
        AgentMsgType::Progress => (TEXT_MUTED, BG_SUBTLE),
        AgentMsgType::ApprovalRequest => (AMBER, AMBER_SOFT),
        AgentMsgType::ApprovalDecision => (GREEN, GREEN_SOFT),
        AgentMsgType::Handoff => (TEAL, TEAL_SOFT),
        AgentMsgType::Status => (TEXT_MUTED, BG_SUBTLE),
        AgentMsgType::Error => (ROSE, ROSE_SOFT),
    }
}

fn tab_btn_badge(ui: &mut egui::Ui, label: &str, active: bool, width: f32, badge: usize) -> bool {
    let btn = egui::Button::new(
        RichText::new(label)
            .size(11.8)
            .strong()
            .color(if active { TEAL } else { TEXT_MUTED }),
    )
    .fill(if active { TEAL_SOFT } else { BG_SUBTLE })
    .stroke(Stroke::new(1.0_f32, if active { TEAL_BORDER } else { BORDER }))
    .corner_radius(CornerRadius::same(8))
    .min_size(Vec2::new(width, 30.0));
    let resp = ui.add(btn);
    if badge > 0 {
        let pos = egui::pos2(resp.rect.right() - 7.0, resp.rect.top() + 7.0);
        ui.painter().circle_filled(pos, 4.0, AMBER);
    }
    resp.clicked()
}

fn draw_whatsapp_item(
    ui: &mut egui::Ui,
    item: &FeedItem,
    max_w: f32,
    expanded: bool,
    is_copied: bool,
    thumb: Option<&egui::TextureHandle>,
    actions: &mut Vec<BubbleAction>,
) {
    match item {
        FeedItem::ChatTx {
            id,
            text,
            ts_ms,
            rtt_ms,
            ..
        } => {
            ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
                draw_bubble(
                    ui,
                    true,
                    id,
                    "you",
                    text,
                    false,
                    *ts_ms,
                    *rtt_ms,
                    max_w,
                    expanded,
                    is_copied,
                    actions,
                );
            });
        }
        FeedItem::ChatRx {
            id,
            from,
            text,
            is_json,
            ts_ms,
        } => {
            ui.with_layout(Layout::left_to_right(Align::TOP), |ui| {
                draw_bubble(
                    ui,
                    false,
                    id,
                    from,
                    text,
                    *is_json,
                    *ts_ms,
                    None,
                    max_w,
                    expanded,
                    is_copied,
                    actions,
                );
            });
        }
        FeedItem::FileDone {
            id,
            outgoing,
            file_name,
            bytes,
            mb_per_sec,
            skipped,
            total_chunks,
            blake3_short,
            saved_path,
            ts_ms,
        } => {
            let align = if *outgoing {
                Layout::right_to_left(Align::TOP)
            } else {
                Layout::left_to_right(Align::TOP)
            };
            ui.with_layout(align, |ui| {
                let (ext_label, ext_fg, ext_bg) = file_badge(file_name);
                Frame::new()
                    .fill(BG_WHITE)
                    .stroke(Stroke::new(
                        1.0_f32,
                        if *outgoing { TEAL_BORDER } else { BORDER },
                    ))
                    .corner_radius(CornerRadius::same(13))
                    .inner_margin(Margin::symmetric(13, 10))
                    .show(ui, |ui| {
                        ui.set_max_width(max_w.min(460.0));
                        ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                            ui.horizontal(|ui| {
                                pill(ui, ext_label, ext_fg, ext_bg);
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 1.0;
                                    ui.label(
                                        RichText::new(file_name)
                                            .size(13.0)
                                            .strong()
                                            .color(TEXT_DARK),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "{} · {} · blake3:{} · {}",
                                            if *outgoing { "Sent" } else { "Received" },
                                            fmt_bytes(*bytes),
                                            blake3_short,
                                            format_time(*ts_ms)
                                        ))
                                        .size(10.5)
                                        .color(TEXT_MUTED),
                                    );
                                });
                                ui.add_space(8.0);
                                if *skipped > 0 {
                                    pill(
                                        ui,
                                        &format!("delta {skipped}/{total_chunks}"),
                                        AMBER,
                                        AMBER_SOFT,
                                    );
                                } else {
                                    pill(ui, &format!("{mb_per_sec:.1} MB/s"), TEAL, TEAL_SOFT);
                                }
                            });
                            if let Some(p) = saved_path {
                                let path_buf = PathBuf::from(p);
                                if let Some(tex) = thumb {
                                    ui.add_space(6.0);
                                    let raw = tex.size_vec2();
                                    let scale = (340.0 / raw.x.max(1.0))
                                        .min(200.0 / raw.y.max(1.0))
                                        .min(1.0);
                                    let img_widget = egui::Image::new(tex)
                                        .fit_to_exact_size(raw * scale)
                                        .corner_radius(CornerRadius::same(8))
                                        .sense(egui::Sense::click());
                                    if ui
                                        .add(img_widget)
                                        .on_hover_text("Click to open full image")
                                        .clicked()
                                    {
                                        let _ = Command::new("xdg-open").arg(&path_buf).spawn();
                                    }
                                }
                                ui.add_space(6.0);
                                ui.horizontal(|ui| {
                                    if bubble_action_btn(ui, "Open") {
                                        let _ = Command::new("xdg-open").arg(&path_buf).spawn();
                                    }
                                    if bubble_action_btn(ui, "Folder") {
                                        if let Some(dir) = path_buf.parent() {
                                            let _ = Command::new("xdg-open").arg(dir).spawn();
                                        }
                                    }
                                    if path_buf.exists() && bubble_action_btn(ui, "Forward") {
                                        actions.push(BubbleAction::Forward(ForwardPayload::File {
                                            file_name: file_name.clone(),
                                            path: path_buf,
                                        }));
                                    }
                                    let _ = id;
                                });
                            }
                        });
                    });
            });
        }
        FeedItem::Notice { text, .. } => {
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(text).size(11.2).color(TEXT_LIGHT));
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_bubble(
    ui: &mut egui::Ui,
    outgoing: bool,
    id: &str,
    sender: &str,
    text: &str,
    is_json: bool,
    ts_ms: u64,
    rtt_ms: Option<f64>,
    max_w: f32,
    expanded: bool,
    is_copied: bool,
    actions: &mut Vec<BubbleAction>,
) {
    let (quote_opt, body_text) = split_quote(text);
    let lines: Vec<&str> = body_text.lines().collect();
    let is_long = lines.len() > COLLAPSE_LINES || body_text.chars().count() > COLLAPSE_CHARS;
    let display_text: String = if is_long && !expanded {
        let mut preview: String = lines
            .iter()
            .take(5)
            .copied()
            .collect::<Vec<_>>()
            .join("\n");
        if preview.chars().count() > 280 {
            preview = preview.chars().take(280).collect::<String>() + "…";
        } else {
            preview.push('…');
        }
        preview
    } else {
        body_text.to_string()
    };

    let look_code = is_json
        || (body_text.trim_start().starts_with('{') && body_text.trim_end().ends_with('}'))
        || body_text.contains("```");

    let fill = if outgoing { TEAL_OUT } else { BG_WHITE };
    let border = if outgoing { TEAL_BORDER } else { BORDER };

    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius {
            nw: 13,
            ne: 13,
            sw: if outgoing { 13 } else { 4 },
            se: if outgoing { 4 } else { 13 },
        })
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_max_width(max_w);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;

                // Sender label on incoming bubbles
                if !outgoing {
                    ui.label(
                        RichText::new(if is_json {
                            format!("{sender} · JSON")
                        } else {
                            sender.to_string()
                        })
                        .size(10.8)
                        .strong()
                        .color(if is_json { AMBER } else { TEAL }),
                    );
                }

                // Quoted reply strip
                if let Some(quote) = quote_opt {
                    Frame::new()
                        .fill(if outgoing { TEAL_SOFT } else { BG_SUBTLE })
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(8, 5))
                        .show(ui, |ui| {
                            ui.label(RichText::new(quote).size(11.5).italics().color(TEXT_MUTED));
                        });
                }

                // Body text or monospace code/JSON card
                if look_code {
                    Frame::new()
                        .fill(BG_CODE)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(9, 6))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&display_text)
                                        .size(12.0)
                                        .monospace()
                                        .color(TEXT_DARK),
                                )
                                .wrap(),
                            );
                        });
                } else {
                    ui.add(
                        egui::Label::new(
                            RichText::new(&display_text).size(13.2).color(TEXT_DARK),
                        )
                        .wrap(),
                    );
                }

                // Expand / collapse toggle
                if is_long {
                    let toggle_lbl = if expanded {
                        "Show less".to_string()
                    } else if lines.len() > COLLAPSE_LINES {
                        format!("Show more ({} lines)", lines.len())
                    } else {
                        "Show more".to_string()
                    };
                    if ui
                        .link(RichText::new(toggle_lbl).size(11.3).strong().color(TEAL_DARK))
                        .clicked()
                    {
                        actions.push(BubbleAction::ToggleExpand(id.to_string()));
                    }
                }

                // Footer row: timestamp + delivery ticks + subtle 1-click actions
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let ts_label = if outgoing {
                        match rtt_ms {
                            Some(ms) => format!("{}  · Sent {ms:.1} ms", format_time(ts_ms)),
                            None => format!("{}  · Sent", format_time(ts_ms)),
                        }
                    } else {
                        format_time(ts_ms)
                    };
                    ui.label(RichText::new(ts_label).size(10.0).color(TEXT_MUTED));
                    ui.add_space(4.0);

                    if bubble_action_btn(ui, if is_copied { "Copied" } else { "Copy" }) {
                        actions.push(BubbleAction::Copy {
                            id: id.to_string(),
                            text: text.to_string(),
                        });
                    }
                    if bubble_action_btn(ui, "Reply") {
                        let snippet: String = body_text
                            .lines()
                            .next()
                            .unwrap_or("")
                            .chars()
                            .take(64)
                            .collect();
                        actions.push(BubbleAction::Reply(ReplyTarget {
                            sender: sender.to_string(),
                            snippet,
                        }));
                    }
                    if bubble_action_btn(ui, "Forward") {
                        let label: String = body_text.chars().take(60).collect();
                        actions.push(BubbleAction::Forward(ForwardPayload::Text {
                            label,
                            text: text.to_string(),
                        }));
                    }
                });
            });
        });
}

fn split_quote(text: &str) -> (Option<String>, &str) {
    if let Some(rest) = text.strip_prefix("> ") {
        if let Some((q, body)) = rest.split_once("\n\n") {
            return (Some(q.to_string()), body);
        }
    }
    (None, text)
}

fn format_time(ts_ms: u64) -> String {
    Local
        .timestamp_millis_opt(ts_ms as i64)
        .single()
        .map(|dt| dt.format("%H:%M").to_string())
        .unwrap_or_default()
}

fn format_day_label(ts_ms: u64) -> String {
    let Some(dt) = Local.timestamp_millis_opt(ts_ms as i64).single() else {
        return "Today".into();
    };
    let today = Local::now().date_naive();
    let d = dt.date_naive();
    if d == today {
        "Today".into()
    } else if d == today.pred_opt().unwrap_or(today) {
        "Yesterday".into()
    } else {
        dt.format("%b %d").to_string()
    }
}

fn file_badge(name: &str) -> (&'static str, Color32, Color32) {
    let ext = Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "pdf" => ("PDF", ROSE, ROSE_SOFT),
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "svg" => ("IMG", BLUE, BLUE_SOFT),
        "zip" | "tar" | "gz" | "xz" | "7z" => ("ZIP", AMBER, AMBER_SOFT),
        "sh" | "py" | "rs" | "json" | "toml" | "md" | "txt" => ("TXT", TEAL_DARK, TEAL_SOFT),
        _ => ("FILE", TEXT_MUTED, BG_SUBTLE),
    }
}

fn bubble_action_btn(ui: &mut egui::Ui, label: &str) -> bool {
    let btn = egui::Button::new(RichText::new(label).size(10.0).color(TEXT_MUTED))
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(5))
        .min_size(Vec2::new(0.0, 16.0));
    ui.add(btn).clicked()
}

fn quick_chip(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(RichText::new(label).size(11.5).strong().color(TEXT_DARK))
        .fill(BG_WHITE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(CornerRadius::same(8))
        .min_size(Vec2::new(0.0, 26.0));
    ui.add(btn)
}

fn small_header_btn(ui: &mut egui::Ui, label: &str, active: bool) -> egui::Response {
    let btn = egui::Button::new(
        RichText::new(label)
            .size(12.0)
            .color(if active { TEAL_DARK } else { TEXT_DARK }),
    )
    .fill(if active { TEAL_SOFT } else { BG_WHITE })
    .stroke(Stroke::new(1.0_f32, if active { TEAL_BORDER } else { BORDER }))
    .corner_radius(CornerRadius::same(8))
    .min_size(Vec2::new(56.0, 28.0));
    ui.add(btn)
}

fn pill(ui: &mut egui::Ui, label: &str, fg: Color32, bg: Color32) {
    Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(99))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(label).size(10.2).strong().color(fg));
        });
}

fn load_favorites() -> Vec<PeerEntry> {
    let Ok(text) = fs::read_to_string(favorites_file_path()) else {
        return Vec::new();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

fn save_favorites(favs: &[PeerEntry]) {
    let path = favorites_file_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(favs) {
        let _ = fs::write(&path, json);
    }
}

fn draw_brand_badge(painter: &egui::Painter, rect: egui::Rect) {
    painter.rect_filled(rect, CornerRadius::same(9), TEAL);
    let c = rect.center();
    let s = rect.width() / 34.0;
    // Subtle outer Wi-Fi ring
    painter.circle_stroke(
        c,
        11.2 * s,
        Stroke::new(1.1 * s, Color32::from_rgba_unmultiplied(255, 255, 255, 55)),
    );
    // Curved exchange arcs approximated with smooth polylines
    let mut upper = Vec::new();
    let mut lower = Vec::new();
    for i in 0..=10 {
        let t = i as f32 / 10.0;
        let a1 = std::f32::consts::PI * (0.94 + t * 0.68);
        upper.push(c + Vec2::new(a1.cos(), a1.sin()) * (8.6 * s));
        let a2 = std::f32::consts::PI * (-0.06 + t * 0.68);
        lower.push(c + Vec2::new(a2.cos(), a2.sin()) * (8.6 * s));
    }
    painter.add(egui::Shape::line(
        upper,
        Stroke::new(2.0 * s, Color32::from_rgba_unmultiplied(255, 255, 255, 235)),
    ));
    painter.add(egui::Shape::line(
        lower,
        Stroke::new(2.0 * s, Color32::from_rgba_unmultiplied(208, 255, 247, 230)),
    ));
    // Central twin parallel QUIC lane bars
    painter.line_segment(
        [c + Vec2::new(-2.8 * s, 1.8 * s), c + Vec2::new(0.8 * s, -2.0 * s)],
        Stroke::new(1.9 * s, Color32::WHITE),
    );
    painter.line_segment(
        [c + Vec2::new(-0.8 * s, 2.8 * s), c + Vec2::new(2.8 * s, -1.0 * s)],
        Stroke::new(1.9 * s, Color32::from_rgb(189, 253, 243)),
    );
    // Two peer nodes
    let bl = c + Vec2::new(-7.4 * s, 6.8 * s);
    let tr = c + Vec2::new(7.4 * s, -6.8 * s);
    painter.circle_filled(bl, 3.0 * s, Color32::WHITE);
    painter.circle_filled(bl, 1.3 * s, TEAL_DARK);
    painter.circle_filled(tr, 3.0 * s, Color32::WHITE);
    painter.circle_filled(tr, 1.3 * s, TEAL);
}

fn is_image_file(name: &str) -> bool {
    let ext = Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp")
}

fn read_clipboard_png() -> Option<([u8; 32], Vec<u8>)> {
    let bytes = Command::new("wl-paste")
        .args(["--no-newline", "--type", "image/png"])
        .output()
        .ok()
        .filter(|o| o.status.success() && !o.stdout.is_empty())
        .map(|o| o.stdout)
        .or_else(|| {
            Command::new("xclip")
                .args(["-selection", "clipboard", "-t", "image/png", "-o"])
                .output()
                .ok()
                .filter(|o| o.status.success() && !o.stdout.is_empty())
                .map(|o| o.stdout)
        })?;
    if bytes.len() > 15 * 1024 * 1024 {
        return None;
    }
    Some((*blake3::hash(&bytes).as_bytes(), bytes))
}

fn read_clipboard_text() -> Option<([u8; 32], String)> {
    let text = Command::new("wl-paste")
        .arg("--no-newline")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .or_else(|| {
            Command::new("xclip")
                .args(["-selection", "clipboard", "-o"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        })?;
    if text.trim().is_empty() || text.len() > 32 * 1024 {
        return None;
    }
    Some((*blake3::hash(text.as_bytes()).as_bytes(), text))
}

fn write_clipboard_text(text: &str) {
    let owned = text.to_string();
    std::thread::spawn(move || {
        let spawned = Command::new("wl-copy")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .or_else(|_| {
                Command::new("xclip")
                    .args(["-selection", "clipboard", "-i"])
                    .stdin(std::process::Stdio::piped())
                    .spawn()
            });
        if let Ok(mut child) = spawned {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(owned.as_bytes());
            }
            let _ = child.wait();
        }
    });
}

fn spawn_node_event_forwarder(
    rt: &Arc<tokio::runtime::Runtime>,
    node: &Arc<LanNode>,
    tx: Sender<UiMsg>,
    ctx: egui::Context,
) -> tokio::task::JoinHandle<()> {
    let mut ev_rx = node.events.subscribe();
    rt.spawn(async move {
        while let Ok(ev) = ev_rx.recv().await {
            if tx.send(UiMsg::NodeEv(ev)).is_err() {
                break;
            }
            ctx.request_repaint();
        }
    })
}

fn load_tray_icon_pixmap() -> Vec<ksni::Icon> {
    let bytes = include_bytes!("../../assets/lanquic.png");
    let Ok(img) = image::load_from_memory(bytes) else {
        return Vec::new();
    };
    let rgba = img
        .resize_exact(32, 32, image::imageops::FilterType::Lanczos3)
        .into_rgba8();
    // StatusNotifierItem expects ARGB32 network byte order ([A, R, G, B]).
    let mut data = Vec::with_capacity(32 * 32 * 4);
    for px in rgba.pixels() {
        data.extend_from_slice(&[px[3], px[0], px[1], px[2]]);
    }
    vec![ksni::Icon {
        width: 32,
        height: 32,
        data,
    }]
}

struct LanQuicTray {
    alias: String,
    icon_pixmap: Vec<ksni::Icon>,
    tx: Sender<UiMsg>,
    ctx: egui::Context,
    quit_flag: Arc<AtomicBool>,
}

impl LanQuicTray {
    fn trigger_show(&self) {
        let _ = self.tx.send(UiMsg::ShowWindow);
        self.ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        self.ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        self.ctx.send_viewport_cmd(ViewportCommand::Focus);
        self.ctx.request_repaint();
    }

    fn trigger_quit(&self) {
        self.quit_flag.store(true, Ordering::SeqCst);
        let _ = self.tx.send(UiMsg::QuitApp);
        self.ctx.send_viewport_cmd(ViewportCommand::Close);
        self.ctx.request_repaint();
        // Failsafe in case Wayland suppresses viewport close delivery.
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(350));
            std::process::exit(0);
        });
    }
}

impl ksni::Tray for LanQuicTray {
    fn id(&self) -> String {
        "lanquic".into()
    }

    fn title(&self) -> String {
        format!("lanquic — {}", self.alias)
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.icon_pixmap.clone()
    }

    fn activate(&mut self, _x: i32, _y: i32, _xdg_token: Option<String>) {
        self.trigger_show();
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;
        vec![
            StandardItem {
                label: "Open lanquic".into(),
                activate: Box::new(|this: &mut Self, _| this.trigger_show()),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: format!("{} · Wi-Fi only", self.alias),
                enabled: false,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Quit".into(),
                activate: Box::new(|this: &mut Self, _| this.trigger_quit()),
                ..Default::default()
            }
            .into(),
        ]
    }
}

fn load_app_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../../assets/lanquic.png");
    let img = image::load_from_memory(bytes).ok()?.into_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

fn draw_wifi_radar(ui: &mut egui::Ui, ctx: &egui::Context, animate: bool) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 92.0), egui::Sense::hover());
    let center = rect.center();
    let t = ctx.input(|i| i.time) as f32;
    let p = ui.painter();
    for i in 0..3 {
        let phase = if animate {
            (t * 0.9 + i as f32 * 0.33).fract()
        } else {
            (i as f32 + 1.0) * 0.30
        };
        let radius = 10.0 + phase * 32.0;
        let alpha = ((1.0 - phase) * 160.0).clamp(25.0, 160.0) as u8;
        p.circle_stroke(
            center,
            radius,
            Stroke::new(1.5_f32, Color32::from_rgba_unmultiplied(15, 157, 142, alpha)),
        );
    }
    p.circle_filled(center, 7.0, TEAL);
    if animate {
        ctx.request_repaint_after(Duration::from_millis(40));
    }
}

fn fmt_bytes(b: u64) -> String {
    if b >= 1_000_000_000 {
        format!("{:.2} GB", b as f64 / 1e9)
    } else if b >= 1_000_000 {
        format!("{:.2} MB", b as f64 / 1e6)
    } else if b >= 1_000 {
        format!("{:.1} KB", b as f64 / 1e3)
    } else {
        format!("{b} B")
    }
}

fn apply_light_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::light();
    visuals.window_fill = BG_WHITE;
    visuals.panel_fill = BG_CANVAS;
    visuals.extreme_bg_color = BG_WHITE;
    visuals.selection.bg_fill = TEAL_SOFT;
    visuals.selection.stroke = Stroke::new(1.0_f32, TEAL);
    visuals.widgets.noninteractive.bg_fill = BG_WHITE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(9);
    visuals.widgets.inactive.bg_fill = BG_WHITE;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(9);
    visuals.widgets.hovered.bg_fill = BG_SUBTLE;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, TEAL_BORDER);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(9);
    visuals.widgets.active.bg_fill = TEAL_SOFT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, TEAL);
    visuals.widgets.active.corner_radius = CornerRadius::same(9);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(10.0, 5.0);
    ctx.set_style(style);
}

fn main() -> Result<()> {
    let args = Args::parse();
    let mut settings = load_settings();
    if let Some(a) = args.alias {
        settings.alias = a;
    }
    if let Some(t) = args.token {
        settings.token = t;
    }
    if let Some(i) = args.inbox {
        settings.inbox_dir = i.display().to_string();
    }
    let screenshot_path = args.screenshot;
    let initial_tab = match args.tab.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("agents") | Some("agent") => Tab::Agents,
        Some("inbox") => Tab::Inbox,
        _ => Tab::Chat,
    };

    let rt = Arc::new(tokio::runtime::Runtime::new()?);
    let identity = Identity::load_or_create(&default_config_dir())?;
    let cfg = NodeConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        alias: settings.alias.clone(),
        token: settings.token.clone(),
        inbox_dir: PathBuf::from(&settings.inbox_dir),
        identity,
        enable_discovery: false,
    };
    let node = Arc::new(rt.block_on(LanNode::start(cfg))?);

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("lanquic")
        .with_app_id("lanquic")
        .with_inner_size([1020.0, 700.0])
        .with_min_inner_size([760.0, 520.0])
        .with_drag_and_drop(true);
    if let Some(icon) = load_app_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let rt_c = rt.clone();
    let node_c = node.clone();
    let _ = eframe::run_native(
        "lanquic",
        native_options,
        Box::new(move |cc| {
            Ok(Box::new(LanQuicApp::new(
                cc,
                settings,
                screenshot_path,
                initial_tab,
                rt_c,
                node_c,
            )))
        }),
    );
    node.shutdown();
    drop(rt);
    std::process::exit(0);
}
