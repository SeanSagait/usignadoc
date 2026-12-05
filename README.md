# Usignadoc

A clean-room, **100% safe Rust** (`#![forbid(unsafe_code)]`) e-signature platform — zero per-seat fees, full data ownership, single-binary deployment, and zero JavaScript/Node.js.

## Features
- **100% Safe Rust**: `#![forbid(unsafe_code)]` enforced workspace-wide; zero `.js`, `.ts`, `.html`, `.css`, or `.sql` files.
- **PAdES-Style Cryptographic Seals (`usignadoc-pdf`)**: Appends a Completion & Audit Certificate page and embeds an Ed25519 + SHA-256 digital seal verifiable via `/api/v1/envelopes/{id}/verify-seal`.
- **Tamper-Evident Hash-Chained Audit Log (`usignadoc-core`)**: Every envelope action is SHA-256 chained from genesis and verifiable on demand.
- **CSV Bulk Send & Signed Webhooks**: Built-in CSV recipient ingestion and HMAC-SHA256 webhook signing/verification.
- **Single-Binary Self-Hosting (`usignadoc-store` + `usignadoc-server`)**: Embedded SQLite persistence and pure-Rust server-rendered Axum web UI + REST API.

## Quick Start

```bash
cargo run -p usignadoc-server
```

Open `http://127.0.0.1:3000` in your browser.

## Environment Variables
- `USIGNADOC_ADDR` (default: `127.0.0.1:3000`)
- `USIGNADOC_DB` (default: `usignadoc.db`)
- `USIGNADOC_WEBHOOK_SECRET` (default: `whsec_dev_change_me`)

## License
MIT
