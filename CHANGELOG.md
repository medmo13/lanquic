# Changelog

All notable changes to **lanquic** are documented in this file.

## [0.1.0] - 2026-12-25

### Added
- **Offline-only QUIC transport (`quinn` + BBR):** Refuses non-LAN IP addresses via `lan_guard`, with zero cloud relays, DNS lookups, or telemetry.
- **Clock-skew-immune Ed25519 mTLS 1.3 + pairing token MAC:** Mutual authentication bound to both peer certificate DERs using keyed `BLAKE3`.
- **Priority-separated streams:** Human chat (`priority=100`), agent coordination (`priority=90`), capabilities RPC (`priority=80`), and parallel `4 MiB` file chunk streams (`priority=-10`).
- **BLAKE3 delta transfer with cancel & resume:** Multi-core chunk hashing skips unchanged chunks on re-send or resume and verifies full-file digests before atomic rename.
- **Dual-channel human chat & agent coordination bus:** Isolated `messages.jsonl` and `agent_bus.jsonl` logs, typed `AgentEnvelope` messages, `lanquic agent send|ask|inbox|caps|handoff`, and human-in-the-loop `Approve / Deny` cards.
- **Minimalist native desktop app (`lanquic-app`):** Light-mode `eframe`/`egui` GUI with `Chat | Agents | Inbox` tabs, inline `png`/`jpeg`/`webp` previews, drag-and-drop, cancel/resume banners, opt-in per-peer clipboard sync, in-app settings, active Wi-Fi scanner/radar, favorites, dock icon, and pure-Rust `ksni` system tray.
- **Terminal UI & background daemon:** Interactive `ratatui` TUI (`lanquic tui`), Unix control socket, `systemd --user` installer (`lanquic install-service`), and built-in Wi-Fi benchmark (`lanquic bench`).
- **Linux portability:** Static-pie `x86_64-unknown-linux-musl` CLI/daemon binary and `GLIBC_2.35`-compatible native desktop binary (`libm.so.6` and `libc.so.6` only).

### Fixed
- Eliminated Wayland hide-trap on window close by defaulting `minimize_to_tray` to `false` and using `ViewportCommand::Minimized(true)` when opted in, plus guaranteed tray `Quit` shutdown and `Ctrl+Q`.
- Moved clipboard seeding, clipboard paste, clipboard write, and folder picker calls off the UI thread.
- Filtered out self/scan probe beacons (`quic_port == 0` or `device_id == "scan-probe"`) in LAN discovery.
