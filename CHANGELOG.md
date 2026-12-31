# Changelog

All notable changes to this project will be documented in this file.

## [1.0.0] - 2026-12-31

### Added
- Standalone pure-Rust (zero external dependencies) Cloudflare clean IPv4/IPv6 scanner with `/24` neighbor and CIDR/file support.
- Anti-DPI TLS ClientHello fragmentation without root or WinDivert.
- REALITY SNI A–F grader (`USE / MAYBE / AVOID`) with `realitySettings` export.
- Data spoofing and protocol mimicry workbench (`http-post`, `dns-tcp`, `tls-appdata`, `entropy-pad`, `sni-decoy-hello`).
- Embedded standalone Web UI (`serve`).
- Automated cross-platform GitHub Releases workflow with SHA256 checksums.
