#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::Mutex;

use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::state::SharedState;

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE_NAME: &str = "usignadoc_session";
const SESSION_TTL_SECS: i64 = 12 * 60 * 60;
const PENDING_STATE_TTL_SECS: i64 = 10 * 60;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("malformed session cookie")]
    Malformed,

    #[error("invalid session signature")]
    InvalidSignature,

    #[error("session expired")]
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionClaims {
    pub email: String,
    pub name: Option<String>,
    pub exp: i64,
}

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub session_secret: Vec<u8>,
}

impl OidcConfig {
    /// Load OIDC configuration from environment variables.
    ///
    /// Returns `None` unless `USIGNADOC_OIDC_ISSUER`, `USIGNADOC_OIDC_CLIENT_ID`, and
    /// `USIGNADOC_OIDC_CLIENT_SECRET` are all set and non-empty.
    pub fn from_env(public_url: &str) -> Option<Self> {
        let issuer = std::env::var("USIGNADOC_OIDC_ISSUER")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())?;
        let client_id = std::env::var("USIGNADOC_OIDC_CLIENT_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let client_secret = std::env::var("USIGNADOC_OIDC_CLIENT_SECRET")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;

        let redirect_uri = format!("{}/auth/callback", public_url.trim_end_matches('/'));
        let session_secret = match std::env::var("USIGNADOC_SESSION_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty())
        {
            Some(s) => s.into_bytes(),
            None => {
                let mut hasher = Sha256::new();
                hasher.update(b"usignadoc-session-v1:");
                hasher.update(client_secret.as_bytes());
                hasher.finalize().to_vec()
            }
        };

        Some(Self {
            issuer,
            client_id,
            client_secret,
            redirect_uri,
            session_secret,
        })
    }
}

#[derive(Debug, Clone)]
struct PendingAuth {
    code_verifier: String,
    created_at: i64,
}

#[derive(Debug)]
pub struct OidcAuth {
    pub config: OidcConfig,
    pending: Mutex<HashMap<String, PendingAuth>>,
}

impl OidcAuth {
    pub fn new(config: OidcConfig) -> Self {
        Self {
            config,
            pending: Mutex::new(HashMap::new()),
        }
    }

    fn store_pending(&self, state: String, code_verifier: String) {
        let now = Utc::now().timestamp();
        if let Ok(mut map) = self.pending.lock() {
            map.retain(|_, v| now - v.created_at <= PENDING_STATE_TTL_SECS);
            map.insert(
                state,
                PendingAuth {
                    code_verifier,
                    created_at: now,
                },
            );
        }
    }

    fn take_pending(&self, state: &str) -> Option<String> {
        let now = Utc::now().timestamp();
        let mut map = self.pending.lock().ok()?;
        let entry = map.remove(state)?;
        if now - entry.created_at <= PENDING_STATE_TTL_SECS {
            Some(entry.code_verifier)
        } else {
            None
        }
    }
}

/// Create an HMAC-SHA256 signed session cookie value: `<base64url(json)>.<base64url(hmac)>`.
pub fn create_session_cookie_value(
    claims: &SessionClaims,
    secret: &[u8],
) -> Result<String, AuthError> {
    let json = serde_json::to_vec(claims).map_err(|_| AuthError::Malformed)?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&json);
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| AuthError::InvalidSignature)?;
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{payload_b64}.{sig_b64}"))
}

/// Verify an HMAC-SHA256 signed session cookie value and enforce its expiration timestamp.
pub fn verify_session_cookie_value(
    cookie_val: &str,
    secret: &[u8],
    now_unix: i64,
) -> Result<SessionClaims, AuthError> {
    let (payload_b64, sig_b64) = cookie_val.split_once('.').ok_or(AuthError::Malformed)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| AuthError::InvalidSignature)?;

    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| AuthError::InvalidSignature)?;
    mac.update(payload_b64.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| AuthError::InvalidSignature)?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| AuthError::Malformed)?;
    let claims: SessionClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| AuthError::Malformed)?;

    if claims.exp <= now_unix {
        return Err(AuthError::Expired);
    }

    Ok(claims)
}

/// Extract and verify the signed session cookie from HTTP request headers.
pub fn extract_session_from_headers(headers: &HeaderMap, secret: &[u8]) -> Option<SessionClaims> {
    let now = Utc::now().timestamp();
    for cookie_hdr in headers.get_all(header::COOKIE) {
        let Ok(cookie_str) = cookie_hdr.to_str() else {
            continue;
        };
        for pair in cookie_str.split(';') {
            let trimmed = pair.trim();
            if let Some((name, val)) = trimmed.split_once('=')
                && name.trim() == SESSION_COOKIE_NAME
                && let Ok(claims) = verify_session_cookie_value(val.trim(), secret, now)
            {
                return Some(claims);
            }
        }
    }
    None
}

/// Generate a `(code_verifier, code_challenge)` pair for OIDC PKCE (S256).
pub fn generate_pkce_pair() -> (String, String) {
    let mut verifier_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut verifier_bytes);
    let verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn random_url_token() -> String {
    let mut bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

fn encode_form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

#[derive(Debug, Deserialize)]
struct OidcDiscovery {
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: Option<String>,
    id_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UserInfo {
    email: Option<String>,
    name: Option<String>,
    preferred_username: Option<String>,
    sub: Option<String>,
}

async fn fetch_discovery(
    client: &reqwest::Client,
    issuer: &str,
) -> Result<OidcDiscovery, String> {
    let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("OIDC discovery request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("OIDC discovery returned HTTP {}", resp.status()));
    }
    resp.json::<OidcDiscovery>()
        .await
        .map_err(|e| format!("OIDC discovery JSON parse failed: {e}"))
}

fn decode_jwt_payload_claims(jwt: &str) -> Option<UserInfo> {
    let mut parts = jwt.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// `GET /auth/login` — redirect to the OIDC provider with state + PKCE S256 challenge.
pub async fn login(State(state): State<SharedState>) -> Response {
    let Some(oidc) = state.oidc.as_ref() else {
        return Redirect::to("/").into_response();
    };

    let discovery = match fetch_discovery(&state.http_client, &oidc.config.issuer).await {
        Ok(d) => d,
        Err(err) => {
            tracing::error!(error = %err, "OIDC discovery failed");
            return (StatusCode::BAD_GATEWAY, err).into_response();
        }
    };

    let oauth_state = random_url_token();
    let (code_verifier, code_challenge) = generate_pkce_pair();
    oidc.store_pending(oauth_state.clone(), code_verifier);

    let query = encode_form(&[
        ("response_type", "code"),
        ("client_id", &oidc.config.client_id),
        ("redirect_uri", &oidc.config.redirect_uri),
        ("scope", "openid email profile"),
        ("state", &oauth_state),
        ("code_challenge", &code_challenge),
        ("code_challenge_method", "S256"),
    ]);
    let sep = if discovery.authorization_endpoint.contains('?') {
        "&"
    } else {
        "?"
    };
    let auth_url = format!("{}{sep}{query}", discovery.authorization_endpoint);
    Redirect::temporary(&auth_url).into_response()
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// `GET /auth/callback` — exchange authorization code, resolve user claims, and set signed session cookie.
pub async fn callback(
    State(state): State<SharedState>,
    Query(params): Query<CallbackQuery>,
) -> Response {
    let Some(oidc) = state.oidc.as_ref() else {
        return Redirect::to("/").into_response();
    };

    if let Some(err) = params.error {
        return (StatusCode::UNAUTHORIZED, format!("OIDC login failed: {err}")).into_response();
    }

    let (Some(code), Some(oauth_state)) = (params.code, params.state) else {
        return (StatusCode::BAD_REQUEST, "Missing code or state parameter").into_response();
    };

    let Some(code_verifier) = oidc.take_pending(&oauth_state) else {
        return (
            StatusCode::UNAUTHORIZED,
            "Invalid or expired OIDC login state",
        )
            .into_response();
    };

    let discovery = match fetch_discovery(&state.http_client, &oidc.config.issuer).await {
        Ok(d) => d,
        Err(err) => return (StatusCode::BAD_GATEWAY, err).into_response(),
    };

    let form_body = encode_form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", &oidc.config.redirect_uri),
        ("client_id", &oidc.config.client_id),
        ("client_secret", &oidc.config.client_secret),
        ("code_verifier", &code_verifier),
    ]);

    let token_resp = match state
        .http_client
        .post(&discovery.token_endpoint)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form_body)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            return (
                StatusCode::UNAUTHORIZED,
                format!("OIDC token exchange failed with HTTP {}", r.status()),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                format!("OIDC token exchange error: {e}"),
            )
                .into_response();
        }
    };

    let tokens: TokenResponse = match token_resp.json().await {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                format!("Invalid OIDC token response: {e}"),
            )
                .into_response();
        }
    };

    let mut user_info: Option<UserInfo> = None;
    if let (Some(userinfo_url), Some(access_token)) = (
        discovery.userinfo_endpoint.as_deref(),
        tokens.access_token.as_deref(),
    ) && let Ok(resp) = state
        .http_client
        .get(userinfo_url)
        .bearer_auth(access_token)
        .send()
        .await
        && resp.status().is_success()
    {
        user_info = resp.json::<UserInfo>().await.ok();
    }

    if user_info.is_none()
        && let Some(id_token) = tokens.id_token.as_deref()
    {
        user_info = decode_jwt_payload_claims(id_token);
    }

    let Some(info) = user_info else {
        return (
            StatusCode::UNAUTHORIZED,
            "Unable to resolve user identity from OIDC provider",
        )
            .into_response();
    };

    let email = info
        .email
        .or(info.preferred_username)
        .or(info.sub)
        .unwrap_or_else(|| "authenticated@usignadoc.local".to_string());

    let claims = SessionClaims {
        email,
        name: info.name,
        exp: Utc::now().timestamp() + SESSION_TTL_SECS,
    };

    let cookie_val = match create_session_cookie_value(&claims, &oidc.config.session_secret) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to sign session cookie",
            )
                .into_response();
        }
    };

    let secure_attr = if state.public_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let set_cookie = format!(
        "{SESSION_COOKIE_NAME}={cookie_val}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECS}{secure_attr}"
    );

    let mut response = Redirect::to("/").into_response();
    if let Ok(hdr) = HeaderValue::from_str(&set_cookie) {
        response.headers_mut().append(header::SET_COOKIE, hdr);
    }
    response
}

/// `GET /auth/logout` — clear the session cookie and redirect to `/`.
pub async fn logout() -> Response {
    let mut response = Redirect::to("/").into_response();
    let clear = format!(
        "{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
    );
    if let Ok(hdr) = HeaderValue::from_str(&clear) {
        response.headers_mut().append(header::SET_COOKIE, hdr);
    }
    response
}

/// Axum middleware that enforces OIDC session authentication when OIDC is configured.
pub async fn require_auth(
    State(state): State<SharedState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(oidc) = state.oidc.as_ref() else {
        return next.run(req).await;
    };

    if extract_session_from_headers(req.headers(), &oidc.config.session_secret).is_some() {
        next.run(req).await
    } else {
        Redirect::to("/auth/login").into_response()
    }
}

/// Constant-time byte slice equality check for API keys and secrets.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Axum middleware that enforces `Authorization: Bearer <USIGNADOC_API_KEY>` on `/api/v1/*`
/// routes when `USIGNADOC_API_KEY` is configured. Remains open when unset for local development.
pub async fn require_api_key(
    State(state): State<SharedState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(expected) = state.api_key.as_deref() else {
        return next.run(req).await;
    };

    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));

    match provided {
        Some(token) if constant_time_eq(token.as_bytes(), expected.as_bytes()) => {
            next.run(req).await
        }
        _ => (
            StatusCode::UNAUTHORIZED,
            axum::Json(serde_json::json!({
                "error": "Unauthorized: valid Authorization: Bearer <USIGNADOC_API_KEY> required"
            })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_session_cookie_roundtrip() {
        let secret = b"super_secret_hmac_key_for_tests";
        let now = 1_700_000_000;
        let claims = SessionClaims {
            email: "alice@acme.com".to_string(),
            name: Some("Alice".to_string()),
            exp: now + 3600,
        };

        let cookie = create_session_cookie_value(&claims, secret).unwrap();
        let verified = verify_session_cookie_value(&cookie, secret, now).unwrap();
        assert_eq!(verified, claims);
    }

    #[test]
    fn signed_session_cookie_rejects_tampering() {
        let secret = b"super_secret_hmac_key_for_tests";
        let now = 1_700_000_000;
        let claims = SessionClaims {
            email: "alice@acme.com".to_string(),
            name: None,
            exp: now + 3600,
        };

        let cookie = create_session_cookie_value(&claims, secret).unwrap();
        let (_, sig) = cookie.split_once('.').unwrap();

        // Forge payload with a different email while keeping the original signature.
        let forged_claims = SessionClaims {
            email: "admin@acme.com".to_string(),
            name: None,
            exp: now + 3600,
        };
        let forged_payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged_claims).unwrap());
        let forged_cookie = format!("{forged_payload}.{sig}");

        assert!(matches!(
            verify_session_cookie_value(&forged_cookie, secret, now),
            Err(AuthError::InvalidSignature)
        ));
    }

    #[test]
    fn signed_session_cookie_rejects_wrong_secret_and_expired() {
        let secret = b"secret_one";
        let now = 1_700_000_000;
        let claims = SessionClaims {
            email: "bob@acme.com".to_string(),
            name: None,
            exp: now + 60,
        };

        let cookie = create_session_cookie_value(&claims, secret).unwrap();
        assert!(matches!(
            verify_session_cookie_value(&cookie, b"secret_two", now),
            Err(AuthError::InvalidSignature)
        ));
        assert!(matches!(
            verify_session_cookie_value(&cookie, secret, now + 61),
            Err(AuthError::Expired)
        ));
    }

    #[test]
    fn pkce_s256_challenge_matches_verifier() {
        let (verifier, challenge) = generate_pkce_pair();
        assert!(!verifier.is_empty());
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(challenge, expected);
    }
}
