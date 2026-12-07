#![forbid(unsafe_code)]

use axum::response::Html;

/// Escape untrusted text for safe HTML interpolation.
pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

// ---------------------------------------------------------------------------
// Inline Lucide-style SVG Icons (100% pure Rust strings, zero external assets)
// ---------------------------------------------------------------------------

pub const ICON_PEN_TOOL: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 19l7-7 3 3-7 7-3-3z"/><path d="M18 13l-1.5-7.5L2 2l3.5 14.5L13 18l5-5z"/><path d="M2 2l7.586 7.586"/><circle cx="11" cy="11" r="2"/></svg>"#;
pub const ICON_FILE_TEXT: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><line x1="10" y1="9" x2="8" y2="9"/></svg>"#;
pub const ICON_SHIELD_CHECK: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>"#;
pub const ICON_UPLOAD: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>"#;
pub const ICON_USERS: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>"#;
pub const ICON_DOWNLOAD: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>"#;
pub const ICON_CHECK_CIRCLE: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>"#;
pub const ICON_CLOCK: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>"#;
pub const ICON_ARROW_RIGHT: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>"#;
pub const ICON_SPARKLES: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3-1.912 5.813a2 2 0 0 1-1.275 1.275L3 12l5.813 1.912a2 2 0 0 1 1.275 1.275L12 21l1.912-5.813a2 2 0 0 1 1.275-1.275L21 12l-5.813-1.912a2 2 0 0 1-1.275-1.275L12 3Z"/></svg>"#;
pub const ICON_LOCK: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>"#;

// ---------------------------------------------------------------------------
// Opinionated Design System (shadcn/ui + Linear aesthetic, 100% in Rust)
// ---------------------------------------------------------------------------

const DESIGN_SYSTEM_CSS: &str = r#"
:root {
  --bg: #fafafa;
  --surface: #ffffff;
  --surface-subtle: #f4f4f5;
  --border: #e4e4e7;
  --border-strong: #d4d4d8;
  --text: #09090b;
  --text-secondary: #52525b;
  --text-muted: #71717a;
  --primary: #18181b;
  --primary-hover: #27272a;
  --primary-fg: #fafafa;
  --accent: #2563eb;
  --accent-soft: #eff6ff;
  --success: #15803d;
  --success-bg: #f0fdf4;
  --success-border: #bbf7d0;
  --warn: #b45309;
  --warn-bg: #fffbeb;
  --warn-border: #fde68a;
  --danger: #b91c1c;
  --danger-bg: #fef2f2;
  --radius-sm: 6px;
  --radius-md: 10px;
  --radius-lg: 14px;
  --shadow-xs: 0 1px 2px rgba(9, 9, 11, 0.04);
  --shadow-sm: 0 1px 3px rgba(9, 9, 11, 0.06), 0 1px 2px rgba(9, 9, 11, 0.04);
  --shadow-md: 0 4px 12px rgba(9, 9, 11, 0.06), 0 2px 4px rgba(9, 9, 11, 0.04);
  --font-sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
  --font-mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
}

*, *::before, *::after { box-sizing: border-box; }
html, body { height: 100%; margin: 0; }
body {
  font-family: var(--font-sans);
  background: var(--bg);
  color: var(--text);
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
a { color: inherit; text-decoration: none; }
.icon { width: 16px; height: 16px; flex-shrink: 0; }

/* App Shell */
.shell { display: grid; grid-template-columns: 248px 1fr; min-height: 100vh; }
.sidebar {
  background: var(--surface);
  border-right: 1px solid var(--border);
  padding: 20px 14px;
  display: flex;
  flex-direction: column;
  gap: 24px;
  position: sticky;
  top: 0;
  height: 100vh;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 4px 10px;
  font-weight: 700;
  font-size: 15px;
  letter-spacing: -0.02em;
}
.brand-mark {
  width: 28px;
  height: 28px;
  border-radius: 8px;
  background: var(--primary);
  color: var(--primary-fg);
  display: grid;
  place-items: center;
}
.nav { display: flex; flex-direction: column; gap: 2px; }
.nav-label {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-muted);
  padding: 0 10px 6px;
}
.nav-item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 10px;
  border-radius: var(--radius-sm);
  color: var(--text-secondary);
  font-weight: 500;
  transition: background 120ms ease, color 120ms ease;
}
.nav-item:hover { background: var(--surface-subtle); color: var(--text); }
.nav-item.active { background: var(--surface-subtle); color: var(--text); font-weight: 600; }
.sidebar-footer {
  margin-top: auto;
  padding: 12px;
  border-radius: var(--radius-md);
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  font-size: 12px;
  color: var(--text-secondary);
}
.sidebar-footer strong { color: var(--text); display: block; margin-bottom: 2px; }

/* Main Workspace */
.main-col { display: flex; flex-direction: column; min-width: 0; }
.topbar {
  height: 60px;
  background: rgba(255, 255, 255, 0.85);
  backdrop-filter: blur(8px);
  border-bottom: 1px solid var(--border);
  padding: 0 28px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  position: sticky;
  top: 0;
  z-index: 10;
}
.topbar-title { font-size: 15px; font-weight: 600; letter-spacing: -0.01em; display: flex; align-items: center; gap: 8px; }
.topbar-actions { display: flex; align-items: center; gap: 10px; }
.content { max-width: 1160px; width: 100%; margin: 0 auto; padding: 28px; display: flex; flex-direction: column; gap: 24px; }

/* Cards & Surfaces */
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow-xs);
  overflow: hidden;
}
.card-header {
  padding: 18px 22px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.card-title { font-size: 15px; font-weight: 600; letter-spacing: -0.01em; margin: 0; }
.card-desc { font-size: 13px; color: var(--text-muted); margin: 2px 0 0; }
.card-body { padding: 20px 22px; }

/* KPI Stat Grid */
.stats-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; }
.stat-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  padding: 18px 20px;
  box-shadow: var(--shadow-xs);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.stat-label { font-size: 12px; font-weight: 500; color: var(--text-muted); display: flex; align-items: center; justify-content: space-between; }
.stat-value { font-size: 26px; font-weight: 700; letter-spacing: -0.03em; font-variant-numeric: tabular-nums; }
.stat-sub { font-size: 12px; color: var(--text-secondary); }

/* Buttons */
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  height: 36px;
  padding: 0 14px;
  border-radius: var(--radius-sm);
  font-size: 13px;
  font-weight: 500;
  border: 1px solid transparent;
  cursor: pointer;
  transition: all 120ms ease;
  white-space: nowrap;
}
.btn-primary { background: var(--primary); color: var(--primary-fg); box-shadow: var(--shadow-xs); }
.btn-primary:hover { background: var(--primary-hover); }
.btn-secondary { background: var(--surface); color: var(--text); border-color: var(--border); box-shadow: var(--shadow-xs); }
.btn-secondary:hover { background: var(--surface-subtle); border-color: var(--border-strong); }
.btn-accent { background: var(--accent); color: #fff; box-shadow: var(--shadow-xs); }
.btn-accent:hover { background: #1d4ed8; }
.btn-sm { height: 30px; padding: 0 10px; font-size: 12px; }
.btn-lg { height: 42px; padding: 0 18px; font-size: 14px; font-weight: 600; width: 100%; }

/* Status Badges */
.badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 9px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 500;
  border: 1px solid var(--border);
  background: var(--surface-subtle);
  color: var(--text-secondary);
}
.badge::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
.badge-completed { background: var(--success-bg); color: var(--success); border-color: var(--success-border); }
.badge-sent, .badge-partially_signed { background: var(--warn-bg); color: var(--warn); border-color: var(--warn-border); }
.badge-draft { background: var(--surface-subtle); color: var(--text-muted); }

/* Data Table */
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th {
  text-align: left;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  padding: 11px 22px;
  background: #fcfcfd;
  border-bottom: 1px solid var(--border);
}
td { padding: 14px 22px; border-bottom: 1px solid var(--border); vertical-align: middle; }
tbody tr:last-child td { border-bottom: none; }
tbody tr:hover { background: #fafafa; }
.doc-cell { display: flex; align-items: center; gap: 11px; }
.doc-icon {
  width: 34px;
  height: 34px;
  border-radius: 8px;
  background: var(--accent-soft);
  color: var(--accent);
  display: grid;
  place-items: center;
  flex-shrink: 0;
}
.doc-title { font-weight: 600; color: var(--text); }
.doc-title:hover { color: var(--accent); }
.doc-meta { font-size: 12px; color: var(--text-muted); }
.mono { font-family: var(--font-mono); font-size: 12px; background: var(--surface-subtle); padding: 2px 6px; border-radius: 4px; color: var(--text-secondary); }

/* Forms */
.grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 20px; }
.split-detail { display: grid; grid-template-columns: 1.45fr 1fr; gap: 22px; align-items: start; }
.field { display: flex; flex-direction: column; gap: 6px; margin-bottom: 14px; }
.field label { font-size: 12px; font-weight: 600; color: var(--text-secondary); }
.input, select, textarea {
  width: 100%;
  padding: 9px 12px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface);
  color: var(--text);
  font-family: inherit;
  font-size: 13px;
  transition: border-color 120ms ease, box-shadow 120ms ease;
}
.input:focus, select:focus, textarea:focus {
  outline: none;
  border-color: var(--accent);
  box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.12);
}
textarea { font-family: var(--font-mono); font-size: 12px; resize: vertical; }

/* Audit Timeline */
.timeline { display: flex; flex-direction: column; gap: 0; }
.timeline-item { display: flex; gap: 12px; padding-bottom: 16px; position: relative; }
.timeline-item:last-child { padding-bottom: 0; }
.timeline-item:not(:last-child)::before {
  content: "";
  position: absolute;
  left: 9px;
  top: 22px;
  bottom: 0;
  width: 1px;
  background: var(--border);
}
.timeline-dot {
  width: 20px;
  height: 20px;
  border-radius: 50%;
  background: var(--success-bg);
  color: var(--success);
  border: 1px solid var(--success-border);
  display: grid;
  place-items: center;
  flex-shrink: 0;
  margin-top: 2px;
}
.timeline-dot .icon { width: 11px; height: 11px; }
.timeline-content { min-width: 0; flex: 1; }
.timeline-action { font-weight: 600; font-size: 13px; }
.timeline-meta { font-size: 12px; color: var(--text-muted); display: flex; flex-wrap: wrap; gap: 8px; margin-top: 2px; }

/* PDF Frame */
.pdf-frame {
  width: 100%;
  height: 620px;
  border: none;
  background: #525659;
  display: block;
}

/* Full-Bleed Signing Portal */
.sign-shell { display: grid; grid-template-columns: 1.55fr 420px; min-height: 100vh; }
.sign-viewer { background: #18181b; display: flex; flex-direction: column; }
.sign-viewer-bar {
  height: 56px;
  padding: 0 20px;
  border-bottom: 1px solid #27272a;
  color: #f4f4f5;
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 13px;
}
.sign-viewer iframe { flex: 1; width: 100%; border: none; min-height: calc(100vh - 56px); }
.sign-panel {
  background: var(--surface);
  border-left: 1px solid var(--border);
  padding: 28px;
  display: flex;
  flex-direction: column;
  gap: 20px;
}
.signer-card {
  padding: 14px 16px;
  border-radius: var(--radius-md);
  background: var(--surface-subtle);
  border: 1px solid var(--border);
}
.legal-note {
  font-size: 12px;
  color: var(--text-muted);
  padding: 12px;
  border-radius: var(--radius-sm);
  background: #fafafa;
  border: 1px solid var(--border);
}

/* Empty State */
.empty-state {
  padding: 48px 24px;
  text-align: center;
  color: var(--text-muted);
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
}
.empty-icon {
  width: 44px;
  height: 44px;
  border-radius: 12px;
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  display: grid;
  place-items: center;
  color: var(--text-secondary);
}

@media (max-width: 1024px) {
  .shell { grid-template-columns: 1fr; }
  .sidebar { display: none; }
  .stats-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .grid-2, .split-detail, .sign-shell { grid-template-columns: 1fr; }
  .sign-viewer iframe { min-height: 480px; }
}
"#;

pub fn app_shell(title: &str, active_nav: &str, topbar_actions: &str, content: &str) -> Html<String> {
    let nav_class = |id: &str| {
        if active_nav == id {
            "nav-item active"
        } else {
            "nav-item"
        }
    };

    Html(format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — Usignadoc</title>
<style>{css}</style>
</head>
<body>
<div class="shell">
  <aside class="sidebar">
    <a href="/" class="brand">
      <span class="brand-mark">{ICON_PEN_TOOL}</span>
      <span>Usignadoc</span>
    </a>
    <nav class="nav">
      <div class="nav-label">Workspace</div>
      <a href="/" class="{nav_dash}">{ICON_FILE_TEXT} Envelopes</a>
      <a href="/#templates" class="{nav_templates}">{ICON_SPARKLES} Templates</a>
      <a href="/#upload" class="{nav_upload}">{ICON_UPLOAD} Send Document</a>
      <a href="/#bulk" class="{nav_bulk}">{ICON_USERS} CSV Bulk Send</a>
      <a href="/webhooks" class="{nav_webhooks}">{ICON_LOCK} Webhooks</a>
      <a href="/roi" class="{nav_roi}">{ICON_CHECK_CIRCLE} ROI Calculator</a>
      <a href="/api/v1/envelopes" class="nav-item" target="_blank">{ICON_SHIELD_CHECK} REST API</a>
    </nav>
    <div class="sidebar-footer">
      <strong>100% Safe Rust Engine</strong>
      Zero per-seat fees &bull; Hybrid Ed25519 + ML-DSA-65 seals &bull; Hash-chained audit logs.
    </div>
  </aside>
  <div class="main-col">
    <header class="topbar">
      <div class="topbar-title">{title}</div>
      <div class="topbar-actions">{topbar_actions}</div>
    </header>
    <main class="content">{content}</main>
  </div>
</div>
</body>
</html>"#,
        title = esc(title),
        css = DESIGN_SYSTEM_CSS,
        nav_dash = nav_class("dashboard"),
        nav_templates = nav_class("templates"),
        nav_upload = nav_class("upload"),
        nav_bulk = nav_class("bulk"),
        nav_webhooks = nav_class("webhooks"),
        nav_roi = nav_class("roi"),
        topbar_actions = topbar_actions,
        content = content,
    ))
}

pub fn standalone_shell(title: &str, body: &str) -> Html<String> {
    Html(format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — Usignadoc</title>
<style>{css}</style>
</head>
<body>{body}</body>
</html>"#,
        title = esc(title),
        css = DESIGN_SYSTEM_CSS,
        body = body,
    ))
}

pub fn status_badge(status: &str) -> String {
    let label = match status {
        "completed" => "Completed & Sealed",
        "sent" => "Awaiting Signature",
        "partially_signed" => "Partially Signed",
        "signed" => "Signed",
        "pending" => "Pending",
        "draft" => "Draft",
        other => other,
    };
    let cls = match status {
        "completed" | "signed" => "badge badge-completed",
        "sent" | "partially_signed" | "pending" => "badge badge-sent",
        _ => "badge badge-draft",
    };
    format!("<span class=\"{cls}\">{label}</span>", label = esc(label))
}

pub fn stat_card(label: &str, value: &str, sub: &str, icon: &str) -> String {
    format!(
        r#"<div class="stat-card">
  <div class="stat-label"><span>{label}</span>{icon}</div>
  <div class="stat-value">{value}</div>
  <div class="stat-sub">{sub}</div>
</div>"#,
        label = esc(label),
        value = esc(value),
        sub = esc(sub),
        icon = icon,
    )
}
