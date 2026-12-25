use crate::discovery::now_ms;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

/// Structured message types carried inside `MessageKind::AgentJson`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentMsgType {
    Request,
    Reply,
    Progress,
    ApprovalRequest,
    ApprovalDecision,
    Handoff,
    Status,
    Error,
}

impl AgentMsgType {
    pub fn label(self) -> &'static str {
        match self {
            Self::Request => "REQUEST",
            Self::Reply => "REPLY",
            Self::Progress => "PROGRESS",
            Self::ApprovalRequest => "APPROVAL",
            Self::ApprovalDecision => "DECISION",
            Self::Handoff => "HANDOFF",
            Self::Status => "STATUS",
            Self::Error => "ERROR",
        }
    }

    pub fn from_cli(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "reply" | "result" => Self::Reply,
            "progress" => Self::Progress,
            "approval" | "approval_request" => Self::ApprovalRequest,
            "decision" | "approval_decision" => Self::ApprovalDecision,
            "handoff" => Self::Handoff,
            "status" => Self::Status,
            "error" | "err" => Self::Error,
            _ => Self::Request,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffFile {
    pub file_name: String,
    pub bytes: u64,
    pub blake3_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_path: Option<String>,
}

/// Versioned envelope serialized as JSON inside `MessageKind::AgentJson` frames.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentEnvelope {
    #[serde(default = "default_version")]
    pub v: u8,
    pub task_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    pub msg_type: AgentMsgType,
    pub title: String,
    pub summary: String,
    #[serde(default = "default_json_obj")]
    pub data: Value,
    #[serde(default)]
    pub requires_approval: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<HandoffFile>,
    #[serde(default = "now_ms")]
    pub ts_ms: u64,
}

fn default_version() -> u8 {
    1
}

fn default_json_obj() -> Value {
    json!({})
}

pub fn new_task_id(prefix: &str) -> String {
    let ts = now_ms();
    let pid = std::process::id() & 0xffff;
    format!("{prefix}-{ts:x}-{pid:04x}")
}

impl AgentEnvelope {
    pub fn new(msg_type: AgentMsgType, title: impl Into<String>, summary: impl Into<String>) -> Self {
        let prefix = match msg_type {
            AgentMsgType::ApprovalRequest => "apr",
            AgentMsgType::Handoff => "hnd",
            AgentMsgType::Progress => "prg",
            _ => "tsk",
        };
        Self {
            v: 1,
            task_id: new_task_id(prefix),
            reply_to: None,
            msg_type,
            title: title.into(),
            summary: summary.into(),
            data: json!({}),
            requires_approval: matches!(msg_type, AgentMsgType::ApprovalRequest),
            approved: None,
            files: Vec::new(),
            ts_ms: now_ms(),
        }
    }

    pub fn is_quiet(&self) -> bool {
        !self.requires_approval
            && !matches!(
                self.msg_type,
                AgentMsgType::ApprovalRequest | AgentMsgType::Handoff | AgentMsgType::Error
            )
    }

    /// Parses a structured `AgentEnvelope` JSON string, or gracefully wraps raw JSON/text.
    pub fn parse_or_wrap(raw: &str) -> Self {
        if let Ok(env) = serde_json::from_str::<AgentEnvelope>(raw) {
            return env;
        }
        let data = serde_json::from_str::<Value>(raw).unwrap_or_else(|_| json!({ "raw": raw }));
        let summary = raw.chars().take(220).collect::<String>();
        Self {
            v: 1,
            task_id: new_task_id("raw"),
            reply_to: None,
            msg_type: AgentMsgType::Status,
            title: "Agent message".into(),
            summary,
            data,
            requires_approval: false,
            approved: None,
            files: Vec::new(),
            ts_ms: now_ms(),
        }
    }

    pub fn to_json_string(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }
}

/// Lightweight host capability summary advertised via `StreamKind::Capabilities`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerCapabilities {
    pub alias: String,
    pub os: String,
    pub arch: String,
    pub glibc: String,
    pub free_disk_gb: f64,
    pub total_disk_gb: f64,
    pub agent_ready: bool,
}

fn read_os_pretty_name() -> String {
    let Ok(text) = fs::read_to_string("/etc/os-release") else {
        return std::env::consts::OS.into();
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
            return rest.trim().trim_matches('"').to_string();
        }
    }
    std::env::consts::OS.into()
}

fn read_glibc_version() -> String {
    let Ok(out) = Command::new("ldd").arg("--version").output() else {
        return "unknown".into();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next().unwrap_or("").trim();
    first
        .split_whitespace()
        .last()
        .filter(|s| s.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .unwrap_or("unknown")
        .to_string()
}

fn read_disk_gb(path: &Path) -> (f64, f64) {
    let target = if path.exists() {
        path
    } else {
        Path::new("/")
    };
    let Ok(out) = Command::new("df").arg("-PB1").arg(target).output() else {
        return (0.0, 0.0);
    };
    if !out.status.success() {
        return (0.0, 0.0);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let Some(line) = text.lines().nth(1) else {
        return (0.0, 0.0);
    };
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 {
        return (0.0, 0.0);
    }
    let total_b = cols[1].parse::<f64>().unwrap_or(0.0);
    let avail_b = cols[3].parse::<f64>().unwrap_or(0.0);
    let gb = 1_000_000_000.0;
    (
        ((avail_b / gb) * 10.0).round() / 10.0,
        ((total_b / gb) * 10.0).round() / 10.0,
    )
}

pub fn collect_local_capabilities(alias: &str, inbox_dir: &Path) -> PeerCapabilities {
    let (free_disk_gb, total_disk_gb) = read_disk_gb(inbox_dir);
    PeerCapabilities {
        alias: alias.to_string(),
        os: read_os_pretty_name(),
        arch: std::env::consts::ARCH.to_string(),
        glibc: read_glibc_version(),
        free_disk_gb,
        total_disk_gb,
        agent_ready: true,
    }
}
