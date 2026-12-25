## Summary

<!-- Describe what this PR changes and why. -->

## Verification

- [ ] `cargo test --release` passes
- [ ] All network paths remain restricted to private LAN subnets (`lan_guard`)
- [ ] `cargo build --release --features gui --bin lanquic-app` succeeds (if GUI touched)
