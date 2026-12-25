# Contributing to lanquic

Thank you for your interest in contributing to **lanquic**.

## Local Development

```bash
git clone https://github.com/medmo13/lanquic.git
cd lanquic
cargo test --release                                   # unit + integration tests
cargo build --release --bin lanquic                    # CLI, daemon, and TUI
cargo build --release --features gui --bin lanquic-app # native desktop GUI
```

## Guidelines

1. **Offline-only invariant:** All network paths must pass through `lan_guard` (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `127/8`, `::1`, `fc00::/7`, `fe80::/10`). Never add cloud relays, external DNS lookups, or telemetry.
2. **Wire compatibility:** Keep existing `bincode` frame structs intact; add new RPCs via new `StreamKind` variants or versioned JSON inside `MessageKind::AgentJson`.
3. **Cross-distro GUI portability:** Avoid mandatory C desktop libraries (`gtk`, `libdbus`, `appindicator`) in `lanquic-app` so Linux builds remain portable across older glibc distributions (`>= 2.35`).
4. **Tests:** Run `cargo test --release` before opening a pull request and include a focused test for new protocol or transfer behavior.
