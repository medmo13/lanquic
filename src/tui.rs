use crate::daemon::LanNode;
use crate::discovery::PeerEntry;
use crate::lan_guard::detect_primary_lan_ipv4;
use crate::protocol::{MessageKind, NodeEvent};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::{Backend, CrosstermBackend};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::broadcast;

#[derive(Clone, Debug)]
pub struct TransferBarState {
    pub label: String,
    pub ratio: f64,
    pub mb_per_sec: f64,
    pub lanes: usize,
}

#[derive(Clone, Debug)]
pub struct AppState {
    pub alias: String,
    pub local_endpoint: String,
    pub device_id: String,
    pub peers: Vec<PeerEntry>,
    pub selected_peer: usize,
    pub messages: Vec<String>,
    pub input: String,
    pub active_transfer: Option<TransferBarState>,
}

impl AppState {
    pub fn new(alias: String, local_endpoint: String, device_id: String) -> Self {
        Self {
            alias,
            local_endpoint,
            device_id,
            peers: Vec::new(),
            selected_peer: 0,
            messages: vec![
                "Offline Wi-Fi mode active (public internet IPs blocked).".into(),
                "Commands: type text + Enter to chat | /send <path> | Up/Down peer | Esc quit"
                    .into(),
            ],
            input: String::new(),
            active_transfer: None,
        }
    }

    pub fn current_peer_addr(&self) -> Option<SocketAddr> {
        self.peers.get(self.selected_peer).map(|p| p.addr)
    }

    pub fn push_msg(&mut self, line: String) {
        self.messages.push(line);
        if self.messages.len() > 200 {
            self.messages.drain(0..self.messages.len() - 200);
        }
    }
}

/// Pure rendering function (directly testable with `ratatui::backend::TestBackend`).
pub fn draw_ui(f: &mut Frame<'_>, state: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(3),
            Constraint::Length(3),
        ])
        .split(f.area());

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " lanquic ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  {}  |  {}  |  id:{}  |  QUIC + Ed25519 mTLS  |  LAN-ONLY",
            state.alias,
            state.local_endpoint,
            &state.device_id[..state.device_id.len().min(8)]
        )),
    ]))
    .block(Block::default().borders(Borders::ALL).title("Status"));
    f.render_widget(header, chunks[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(28), Constraint::Min(30)])
        .split(chunks[1]);

    let peer_items: Vec<ListItem> = if state.peers.is_empty() {
        vec![ListItem::new("(scanning Wi-Fi...)")]
    } else {
        state
            .peers
            .iter()
            .enumerate()
            .map(|(idx, p)| {
                let prefix = if idx == state.selected_peer {
                    "> "
                } else {
                    "  "
                };
                let style = if idx == state.selected_peer {
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(format!("{prefix}{} ({})", p.alias, p.addr.ip())).style(style)
            })
            .collect()
    };
    let peers_widget = List::new(peer_items)
        .block(Block::default().borders(Borders::ALL).title("Wi-Fi Peers"));
    f.render_widget(peers_widget, body[0]);

    let max_lines = body[1].height.saturating_sub(2) as usize;
    let start = state.messages.len().saturating_sub(max_lines);
    let chat_text: Vec<Line> = state.messages[start..]
        .iter()
        .map(|m| Line::from(m.as_str()))
        .collect();
    let chat = Paragraph::new(chat_text)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title("Chat & Events"));
    f.render_widget(chat, body[1]);

    let (label, ratio) = match &state.active_transfer {
        Some(t) => (
            format!(
                "{}  {:.1}%  {:.1} MB/s  ({} lanes)",
                t.label,
                t.ratio * 100.0,
                t.mb_per_sec,
                t.lanes
            ),
            t.ratio.clamp(0.0, 1.0),
        ),
        None => ("Idle — ready for parallel file transfer".into(), 0.0),
    };
    let gauge = Gauge::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Parallel File Transfer"),
        )
        .gauge_style(Style::default().fg(Color::Cyan))
        .ratio(ratio)
        .label(label);
    f.render_widget(gauge, chunks[2]);

    let input = Paragraph::new(state.input.as_str())
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Message or /send <path>"),
        );
    f.render_widget(input, chunks[3]);
}

pub async fn run_tui(node: LanNode, initial_peer: Option<SocketAddr>) -> Result<()> {
    let lan_ip = detect_primary_lan_ipv4()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| node.local_addr.ip().to_string());
    let mut state = AppState::new(
        node.cfg.alias.clone(),
        format!("{lan_ip}:{}", node.local_addr.port()),
        node.cfg.identity.device_id.clone(),
    );

    if let Some(addr) = initial_peer {
        state.peers.push(PeerEntry {
            alias: "peer".into(),
            device_id: "manual".into(),
            addr,
            last_seen_ms: 0,
        });
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut ev_rx = node.events.subscribe();
    let res = tui_loop(&mut terminal, &node, &mut state, &mut ev_rx).await;

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    node.shutdown();
    res
}

async fn tui_loop<B: Backend>(
    terminal: &mut Terminal<B>,
    node: &LanNode,
    state: &mut AppState,
    ev_rx: &mut broadcast::Receiver<NodeEvent>,
) -> Result<()> {
    loop {
        // Refresh discovered peers while preserving any manual peer entry.
        let discovered = node.peers.list_active(Duration::from_secs(10)).await;
        if !discovered.is_empty() {
            state.peers = discovered;
            if state.selected_peer >= state.peers.len() {
                state.selected_peer = 0;
            }
        }

        // Drain incoming node events.
        while let Ok(ev) = ev_rx.try_recv() {
            match ev {
                NodeEvent::MessageReceived {
                    from_alias,
                    payload,
                    ..
                } => state.push_msg(format!("[{from_alias}] {payload}")),
                NodeEvent::FileProgress {
                    file_name,
                    direction,
                    done_bytes,
                    total_bytes,
                    lanes,
                    mb_per_sec,
                    ..
                } => {
                    let ratio = if total_bytes == 0 {
                        1.0
                    } else {
                        done_bytes as f64 / total_bytes as f64
                    };
                    state.active_transfer = Some(TransferBarState {
                        label: format!("{} {file_name}", direction.to_uppercase()),
                        ratio,
                        mb_per_sec,
                        lanes,
                    });
                }
                NodeEvent::FileCompleted {
                    file_name,
                    direction,
                    total_bytes,
                    chunks_skipped,
                    total_chunks,
                    elapsed_ms,
                    ..
                } => {
                    state.active_transfer = None;
                    let mb_s = (total_bytes as f64) / 1_000_000.0 / (elapsed_ms / 1000.0).max(1e-6);
                    state.push_msg(format!(
                        "* {} {file_name} done ({:.2} MB, {mb_s:.1} MB/s, skipped {chunks_skipped}/{total_chunks} chunks)",
                        direction.to_uppercase(),
                        total_bytes as f64 / 1_000_000.0
                    ));
                }
                NodeEvent::System { text } => state.push_msg(format!("* {text}")),
            }
        }

        terminal.draw(|f| draw_ui(f, state))?;

        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match key.code {
                    KeyCode::Esc => break,
                    KeyCode::Up => {
                        state.selected_peer = state.selected_peer.saturating_sub(1);
                    }
                    KeyCode::Down | KeyCode::Tab => {
                        if !state.peers.is_empty() {
                            state.selected_peer = (state.selected_peer + 1) % state.peers.len();
                        }
                    }
                    KeyCode::Backspace => {
                        state.input.pop();
                    }
                    KeyCode::Char(c) => {
                        state.input.push(c);
                    }
                    KeyCode::Enter => {
                        let line = state.input.trim().to_string();
                        state.input.clear();
                        if line.is_empty() {
                            continue;
                        }
                        if line == "/quit" {
                            break;
                        }
                        if let Some(path_str) = line.strip_prefix("/send ") {
                            let Some(addr) = state.current_peer_addr() else {
                                state.push_msg("! No peer selected yet.".into());
                                continue;
                            };
                            let node_c = node.clone();
                            let path = PathBuf::from(path_str.trim());
                            state.push_msg(format!("* Sending {} (2 lanes)...", path.display()));
                            tokio::spawn(async move {
                                if let Err(e) = node_c.send_path(addr, &path, 2).await {
                                    let _ = node_c.events.send(NodeEvent::System {
                                        text: format!("send failed: {e}"),
                                    });
                                }
                            });
                            continue;
                        }
                        let Some(addr) = state.current_peer_addr() else {
                            state.push_msg("! No peer selected yet.".into());
                            continue;
                        };
                        let node_c = node.clone();
                        let line_c = line.clone();
                        state.push_msg(format!("[you] {line}"));
                        tokio::spawn(async move {
                            match node_c.send_message(addr, MessageKind::Chat, line_c).await {
                                Ok((rtt, _)) => {
                                    if rtt.as_millis() > 25 {
                                        let _ = node_c.events.send(NodeEvent::System {
                                            text: format!(
                                                "delivered in {:.1} ms",
                                                rtt.as_secs_f64() * 1000.0
                                            ),
                                        });
                                    }
                                }
                                Err(e) => {
                                    let _ = node_c.events.send(NodeEvent::System {
                                        text: format!("msg failed: {e}"),
                                    });
                                }
                            }
                        });
                    }
                    _ => {}
                }
            }
        } else {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    #[test]
    fn test_tui_headless_render() {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(
            "Big Lemon".into(),
            "192.168.1.14:53318".into(),
            "abcdef0123456789".into(),
        );
        state.peers.push(PeerEntry {
            alias: "Hot Raspberry".into(),
            device_id: "11223344".into(),
            addr: "192.168.1.19:53318".parse().unwrap(),
            last_seen_ms: 0,
        });
        state.push_msg("[Hot Raspberry] hello over QUIC".into());
        state.active_transfer = Some(TransferBarState {
            label: "TX dataset.bin".into(),
            ratio: 0.65,
            mb_per_sec: 112.4,
            lanes: 8,
        });

        terminal.draw(|f| draw_ui(f, &state)).unwrap();
        let buf = terminal.backend().buffer();
        let mut all = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                all.push_str(buf[(x, y)].symbol());
            }
        }
        assert!(all.contains("lanquic"));
        assert!(all.contains("LAN-ONLY"));
        assert!(all.contains("Hot Raspberry"));
        assert!(all.contains("hello over QUIC"));
        assert!(all.contains("TX dataset.bin"));
    }
}
