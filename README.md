<p align="center">
  <img src="assets/lanquic_banner.png" alt="lanquic — two tin cans on a Wi-Fi string" width="100%"/>
</p>

<p align="center">
  <a href="https://github.com/medmo13/lanquic/actions/workflows/ci.yml"><img src="https://github.com/medmo13/lanquic/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="https://github.com/medmo13/lanquic/releases/latest"><img src="https://img.shields.io/github/v/release/medmo13/lanquic?color=0F9D8E" alt="Release"/></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-0F9D8E" alt="License"/></a>
  <img src="https://img.shields.io/badge/rust-stable-0F9D8E?logo=rust&logoColor=white" alt="Rust"/>
  <img src="https://img.shields.io/badge/platform-Linux%20x86__64-0F9D8E?logo=linux&logoColor=white" alt="Platform"/>
</p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#key-capabilities">Capabilities</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#agent-coordination-bus">Agent Bus</a> ·
  <a href="#verification">Verification</a> ·
  <a href="#license">License</a>
</p>

---

## Overview

I built **lanquic** to make everyday communication and sharing effortless between my main work computer, my personal computer, and other nearby PCs over local Wi-Fi/LAN. It lets both people and AI agents on each machine talk, coordinate shared work, and send files and folders directly without going through the internet.

Written in Rust, **lanquic** combines a single static CLI/daemon (`lanquic`), an interactive `ratatui` terminal interface, and a minimalist light-mode native desktop app (`lanquic-app`) over one encrypted `quinn` QUIC transport with Ed25519 mTLS 1.3 and `BLAKE3` delta verification. Every connection is restricted to private local subnets (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `127/8`, `::1`, `fc00::/7`, `fe80::/10`)—no cloud relays, external DNS lookups, or accounts required. Human chat and structured AI-agent coordination share the same tunnel while staying cleanly separated across protocol streams, JSONL logs, notifications, and GUI tabs.

<p align="center">
  <img src="assets/lanquic_demo.gif" alt="lanquic offline chat, file transfer, and agent approval demo" width="840"/>
</p>

---

## Key Capabilities

| Component | Features |
|---|---|
| **Offline QUIC Transport** | `quinn` with BBR congestion control, `lan_guard` private-subnet enforcement, and UDP multicast/broadcast plus active `/24` peer scanning. |
| **Mutual Authentication** | Clock-skew-immune self-signed Ed25519 mTLS 1.3 (`rustls` + `ring`) paired with keyed `BLAKE3` `--token` MACs bound to both peer certificates. |
| **Priority Stream Separation** | Human chat (`priority=100`), agent bus (`priority=90`), capabilities RPC (`priority=80`), and parallel `4 MiB` file chunk streams (`priority=-10`). |
| **BLAKE3 Delta File Transfer** | Multi-core chunk hashing skips unchanged chunks on re-sends or resumed transfers and verifies full-file digests before atomic rename. |
| **Native Desktop App (`lanquic-app`)** | Light minimalist `eframe`/`egui` UI with `Chat \| Agents \| Inbox` tabs, expandable bubbles, inline `png`/`jpeg`/`webp` previews, drag-and-drop, cancel/resume bar, opt-in per-peer clipboard sync, in-app settings, favorites, Wi-Fi radar, and pure-Rust `ksni` system tray (`libm.so.6` + `libc.so.6` only). |
| **Agent Coordination Bus** | Isolated `agent_bus.jsonl` log, versioned `AgentEnvelope` JSON messages, `ask --wait`, `caps`, atomic file `handoff`, and human-in-the-loop `Approve / Deny` cards. |
| **Daemon, TUI & Benchmark** | Background daemon with Unix control socket, `systemd --user` installer (`install-service`), live `ratatui` TUI, and built-in throughput/latency benchmark (`bench`). |

---

## Installation

### Option 1 — Prebuilt Linux `x86_64` Binaries (Recommended)

Download the latest release assets from [GitHub Releases](https://github.com/medmo13/lanquic/releases/latest):

```bash
chmod +x lanquic-linux-x86_64-static lanquic-app-linux-x86_64-glibc2.35
mkdir -p ~/.local/bin
mv lanquic-linux-x86_64-static ~/.local/bin/lanquic
mv lanquic-app-linux-x86_64-glibc2.35 ~/.local/bin/lanquic-app
```

- `lanquic`: fully static `musl` binary (works on any `x86_64` Linux distribution).
- `lanquic-app`: built against `GLIBC_2.35` (Ubuntu 22.04+ and newer distributions; dynamically links only `libm.so.6` and `libc.so.6`).

### Option 2 — Build from Source

```bash
git clone https://github.com/medmo13/lanquic.git
cd lanquic

# CLI, daemon, and terminal UI
cargo build --release --bin lanquic

# Native desktop GUI
cargo build --release --features gui --bin lanquic-app

# Optional: fully static musl CLI/daemon
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=gcc \
CFLAGS_x86_64_unknown_linux_musl="-fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0" \
cargo build --release --bin lanquic --target x86_64-unknown-linux-musl
```

---

## Quickstart

Start the background daemon on both machines (use the same `--token`):

```bash
lanquic install-service --alias "Office PC" --token my-lan-token
```

Or run in the foreground:

```bash
lanquic daemon --alias "Office PC" --token my-lan-token
```

Everyday commands:

```bash
lanquic gui                                                       # launch native desktop app
lanquic peers --token my-lan-token --json                         # discover nearby LAN peers
lanquic ping "Laptop" --count 20 --token my-lan-token             # measure mTLS QUIC RTT
lanquic msg "Laptop" "ready to sync" --token my-lan-token --json  # priority human message
lanquic send "Laptop" ./dataset.tar.gz --lanes 4 --token my-lan-token --json
lanquic bench "Laptop" --size-mib 64 --lanes 1,2,4,8 --token my-lan-token
lanquic tui --alias "Office PC" --peer "Laptop" --token my-lan-token
```

---

## Agent Coordination Bus

Human messages and structured AI-agent traffic are routed to separate logs (`messages.jsonl` vs. `agent_bus.jsonl`), separate GUI tabs (`Chat` vs. `Agents`), and separate notification policies (agent cards notify only on `APPROVAL`, `HANDOFF`, or `ERROR`).

```bash
# Inspect remote OS, architecture, glibc version, and free disk space
lanquic agent caps "Laptop" --token my-lan-token --json

# Send a structured request requiring human Approve / Deny in the peer's GUI
lanquic agent ask "Laptop" \
  --title "Back up workspace" \
  --summary "Archive and transfer ~/Codes (~1.9 GB)" \
  --requires-approval --wait --timeout-secs 120 \
  --token my-lan-token --json

# Transfer files + verified BLAKE3 manifest as one atomic handoff card
lanquic agent handoff "Laptop" \
  --title "Release bundle" \
  --summary "Compiled CLI and checksums" \
  --lanes 4 --token my-lan-token --json \
  ./lanquic ./SHA256SUMS.txt

# Read only unread agent messages (cursor stored in .agent_cursor)
lanquic agent inbox --unread --json
```

---

## Verification

```bash
cargo test --release
```

The test suite verifies LAN subnet enforcement (`lan_guard`), headless `ratatui` TUI rendering, `systemd` unit generation, mTLS pairing-token rejection, parallel 8-lane file transfers with concurrent priority chat RTT checks, BLAKE3 delta chunk skipping, transfer cancellation and resume, isolated `agent_bus.jsonl` routing, and peer capability discovery.

---

## Contributing & Changelog

- Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
- Release notes live in [CHANGELOG.md](CHANGELOG.md).

---

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
