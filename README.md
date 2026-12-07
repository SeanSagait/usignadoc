# Usignadoc

A clean-room, **100% safe Rust** (`#![forbid(unsafe_code)]`) e-signature platform — zero per-seat fees, full data ownership, single-binary deployment, post-quantum hybrid PDF seals, and zero JavaScript/Node.js.

## Features
- **100% Safe Rust**: `#![forbid(unsafe_code)]` enforced workspace-wide; zero `.js`, `.ts`, `.html`, `.css`, or `.sql` files.
- **Two-Field Hybrid Post-Quantum PDF Seals (`usignadoc-pdf`)**: Appends a Completion & Audit Certificate page and embeds a `Hybrid-TwoField-Ed25519-ML-DSA-65-SHA384-v1` digital seal (Ed25519 + NIST FIPS 204 ML-DSA-65 + SHA-384), verifiable via `/api/v1/envelopes/{id}/verify-seal`.
- **Tamper-Evident Hash-Chained Audit Log (`usignadoc-core`)**: Every envelope action is SHA-384 chained from genesis (matching NIST Category 3 / ML-DSA-65), verifiable on demand, and optionally drained in real time to an external SIEM.
- **Envelope Lifecycle Controls**: Multi-signer workflows, CSV bulk send, envelope voiding, and signer decline with automatic audit trail and webhook events.
- **Enterprise Security**: Optional OIDC SSO (PKCE S256 + HMAC-signed session cookies) for the web UI, `Authorization: Bearer` API key authentication for `/api/v1/*`, and HMAC-SHA256 signed webhooks.
- **Single-Binary Self-Hosting (`usignadoc-store` + `usignadoc-server`)**: Embedded SQLite persistence with optional off-DB filesystem blob storage, transactional email via pure-Rust SMTP (STARTTLS) or Resend, and graceful Ctrl+C shutdown.

## Quick Start

```bash
cargo run -p usignadoc-server
```

Open `http://127.0.0.1:3000` in your browser.

## Single-Binary Production Deployment

Build the optimized release binary:

```bash
cargo build --release -p usignadoc-server
```

The standalone binary is produced at `target/release/usignadoc-server` (or `usignadoc-server.exe` on Windows). Deploy it anywhere with a writable data directory:

```bash
export USIGNADOC_ADDR="0.0.0.0:8080"
export USIGNADOC_PUBLIC_URL="https://sign.example.com"
export USIGNADOC_DB="/var/lib/usignadoc/usignadoc.db"
export USIGNADOC_KEY_FILE="/var/lib/usignadoc/usignadoc.key.json"
export USIGNADOC_BLOB_DIR="/var/lib/usignadoc/blobs"
export USIGNADOC_API_KEY="sk_live_replace_with_strong_random_secret"
export USIGNADOC_WEBHOOK_SECRET="whsec_replace_with_strong_random_secret"

./usignadoc-server
```

Send `SIGINT` (`Ctrl+C`) to trigger graceful connection draining and clean shutdown.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `USIGNADOC_ADDR` | `127.0.0.1:3000` | Socket address to bind (`host:port`). |
| `USIGNADOC_PUBLIC_URL` | `http://127.0.0.1:3000` | External base URL used in signing links, emails, and OIDC callbacks. |
| `USIGNADOC_DB` | `usignadoc.db` | Path to the SQLite database file. |
| `USIGNADOC_KEY_FILE` | `usignadoc.key.json` | Path to the persisted hybrid Ed25519 + ML-DSA-65 signing keypair (auto-generated if absent). |
| `USIGNADOC_BLOB_DIR` | *(unset — inline SQLite)* | Optional directory for off-DB PDF blob storage (`local_fs` mode). |
| `USIGNADOC_API_KEY` | *(unset — open for local dev)* | When set, protects all `/api/v1/*` endpoints (except `/api/v1/health`) with `Authorization: Bearer <USIGNADOC_API_KEY>`. |
| `USIGNADOC_WEBHOOK_SECRET` | `whsec_dev_change_me` | Default HMAC-SHA256 signing secret for outbound webhooks (`X-Usignadoc-Signature`). |
| `USIGNADOC_SMTP_HOST` | *(unset)* | SMTP server hostname for pure-Rust STARTTLS transactional signing emails (takes precedence over Resend). |
| `USIGNADOC_SMTP_PORT` | `587` | SMTP server port for STARTTLS relay. |
| `USIGNADOC_SMTP_USER` | *(unset)* | Optional SMTP authentication username. |
| `USIGNADOC_SMTP_PASS` | *(unset)* | Optional SMTP authentication password. |
| `USIGNADOC_RESEND_API_KEY` | *(unset — log links)* | Resend API key for dispatching transactional signing-link emails (fallback when SMTP is unset). |
| `USIGNADOC_EMAIL_FROM` | `Usignadoc <noreply@usignadoc.local>` | `From` header for transactional signing emails (SMTP and Resend). |
| `USIGNADOC_SIEM_URL` | *(unset)* | Optional HTTPS endpoint to receive real-time JSON audit log entries via `POST`. |
| `USIGNADOC_SIEM_TOKEN` | *(unset)* | Optional Bearer token sent to `USIGNADOC_SIEM_URL`. |
| `USIGNADOC_OIDC_ISSUER` | *(unset)* | OIDC issuer URL (enables SSO when set along with client ID and secret). |
| `USIGNADOC_OIDC_CLIENT_ID` | *(unset)* | OIDC OAuth2 client ID. |
| `USIGNADOC_OIDC_CLIENT_SECRET` | *(unset)* | OIDC OAuth2 client secret. |
| `USIGNADOC_SESSION_SECRET` | *(derived from client secret)* | Optional HMAC-SHA256 key for signing OIDC browser session cookies. |
| `RUST_LOG` | `info` | `tracing_subscriber` log filter (e.g., `info`, `usignadoc_server=debug`). |

## REST API Reference

When `USIGNADOC_API_KEY` is configured, include `-H "Authorization: Bearer $USIGNADOC_API_KEY"` on every `/api/v1/*` request except `/api/v1/health`.

### Health Check (Always Public)

```bash
curl -s http://127.0.0.1:3000/api/v1/health
```

Returns `{ status, version, seal_algorithm, oidc_enabled, api_key_enabled, siem_enabled, blob_mode }`.

### List Envelopes

```bash
curl -s -H "Authorization: Bearer $USIGNADOC_API_KEY" \
  http://127.0.0.1:3000/api/v1/envelopes
```

### Add a Signer to an Envelope

```bash
curl -s -X POST \
  -H "Authorization: Bearer $USIGNADOC_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name":"Alex Rivera","email":"alex@partner.com","role":"Counterparty"}' \
  http://127.0.0.1:3000/api/v1/envelopes/<ENVELOPE_ID>/signers
```

### Sign an Envelope via Token

```bash
curl -s -X POST \
  -H "Authorization: Bearer $USIGNADOC_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"signature":"/s/ Alex Rivera"}' \
  http://127.0.0.1:3000/api/v1/sign/<SIGNING_TOKEN>
```

### Void an Uncompleted Envelope

```bash
curl -s -X POST \
  -H "Authorization: Bearer $USIGNADOC_API_KEY" \
  http://127.0.0.1:3000/api/v1/envelopes/<ENVELOPE_ID>/void
```

### Download PDF (Sealed if Completed, Original Otherwise)

```bash
curl -s -L -H "Authorization: Bearer $USIGNADOC_API_KEY" \
  -o document.pdf \
  http://127.0.0.1:3000/api/v1/envelopes/<ENVELOPE_ID>/pdf
```

### Verify Cryptographic Seal

```bash
curl -s -H "Authorization: Bearer $USIGNADOC_API_KEY" \
  http://127.0.0.1:3000/api/v1/envelopes/<ENVELOPE_ID>/verify-seal
```

### Inspect Hash-Chained Audit Trail

```bash
curl -s -H "Authorization: Bearer $USIGNADOC_API_KEY" \
  http://127.0.0.1:3000/api/v1/envelopes/<ENVELOPE_ID>/audit
```

### Manage Webhooks

```bash
# List webhook subscriptions and recent deliveries
curl -s -H "Authorization: Bearer $USIGNADOC_API_KEY" \
  http://127.0.0.1:3000/api/v1/webhooks

# Register a webhook endpoint
curl -s -X POST \
  -H "Authorization: Bearer $USIGNADOC_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://hooks.example.com/usignadoc","description":"CRM Sync","secret":"whsec_custom"}' \
  http://127.0.0.1:3000/api/v1/webhooks
```

## License
MIT
