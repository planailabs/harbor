use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora::prelude::*;
use std::collections::HashMap;
use std::sync::Arc;

/// A route target — either direct (local) or relay (via mac-mgmt relay).
#[derive(Debug, Clone)]
pub enum Route {
    /// Direct TCP upstream (local webspace, Harbor server).
    Direct(String),
    /// Static folder served by the Harbor origin: proxy to `upstream` (the
    /// Harbor server), passing the Host through and injecting the internal token
    /// + webspace id so the server serves the folder's files.
    StaticOrigin {
        upstream: String,
        webspace_id: String,
    },
    /// Relay tunnel — proxy via HTTPS to relay server with token auth.
    Relay {
        /// host:port to connect to
        upstream: String,
        /// Full relay URL (e.g. https://abc123-ollama.relay.plan.ai)
        url: String,
        /// Relay hostname for the Host header
        relay_host: String,
        /// Whether to use TLS to the relay
        tls: bool,
        /// SNI hostname for TLS
        sni: String,
        /// Proxy token to inject as X-Proxy-Token header
        proxy_token: String,
        /// Keep the visitor's Host header instead of rewriting to `relay_host`
        /// (tunnel folders only; SNI still uses the relay hostname).
        passthrough_host: bool,
        /// Ready-to-send Authorization header value for the upstream
        /// (tunnel folders with a basic_auth credential).
        basic_authorization: Option<String>,
        /// Client certificate presented to the upstream during the TLS
        /// handshake (tunnel folders with a client_cert credential).
        client_cert: Option<Arc<pingora::utils::tls::CertKey>>,
    },
}

/// Auth mode for a route.
#[derive(Debug, Clone)]
pub enum AuthMode {
    None,
    Oidc {
        org_id: uuid::Uuid,
    },
    /// Cookie-based basic-auth gate. The proxy holds only the credential list
    /// id; credentials are validated on the Harbor login form, and sessions are
    /// verified per-request via the internal API.
    Basic {
        list_id: uuid::Uuid,
    },
    /// Refuse every request. Used when the route table names an auth mode this
    /// build does not understand, or a mode whose configuration is incomplete:
    /// a gate must never be dropped because of a typo or a version skew.
    Deny,
}

/// Which of the edge's security headers a folder gets (set per folder in the
/// Harbor UI). The default is all of them, framing denied.
#[derive(Debug, Clone)]
pub struct HeaderPolicy {
    /// Off: none of HSTS, nosniff, Referrer-Policy or the framing block.
    pub enabled: bool,
    /// Who may frame the folder, as a CSP source list. None = nobody.
    pub frame_ancestors: Option<String>,
}

impl Default for HeaderPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            frame_ancestors: None,
        }
    }
}

/// Per-request context — carries relay info from upstream_peer to upstream_request_filter.
#[derive(Default)]
pub struct RequestCtx {
    /// The matched folder's header policy; the default for anything the proxy
    /// answers before a folder is matched.
    headers: HeaderPolicy,
    relay: Option<RelayCtx>,
    /// Folder mount prefix (e.g. "/api") to strip from the request path before
    /// forwarding upstream. "/" or empty means pass-through.
    mount_prefix: String,
    /// When set, this request is for a static folder served by the Harbor
    /// origin: passthrough Host and inject the internal token + this webspace id.
    origin_static: Option<String>,
    /// The normalized request path (see [`normalize_path`]). Folder matching,
    /// the mount strip and the forwarded URI all use this one value.
    path: String,
    /// The folder matched during `request_filter`, reused by `upstream_peer`.
    /// Re-matching there could pick a different folder after a route reload,
    /// i.e. authorize one route and proxy to another.
    route: Option<Route>,
}

struct RelayCtx {
    host: String,
    proxy_token: String,
    path_prefix: String,
    passthrough_host: bool,
    basic_authorization: Option<String>,
}

/// One mounted folder under a host: its path prefix, route target, auth,
/// header policy, and the QUIC upstream WebTransport sessions go to (none:
/// WebTransport to the folder is refused).
pub type Folder = (
    String,
    Route,
    AuthMode,
    HeaderPolicy,
    Option<crate::webtransport::QuicUpstream>,
);

/// Whether a request's host is routable, unknown, or the table is still empty.
enum HostState {
    Known,
    Unknown,
    Starting,
}

/// The Pingora HTTP proxy that routes requests by Host header, then by the
/// longest matching folder path prefix. Each host maps to a list of folders
/// sorted by descending prefix length (longest match wins).
///
/// One value serves every listener (HTTP, HTTPS, HTTP/3); clones share the
/// route table.
#[derive(Clone)]
pub struct HarborProxy {
    pub routes: Arc<ArcSwap<HashMap<String, Vec<Folder>>>>,
    pub domain: String,
    /// Old hostnames of Harbor (lowercase), answered with a 308 to `domain`.
    pub redirect_domains: Vec<String>,
    pub internal_token: String,
    /// Base URL of the Harbor server's internal API (basic-auth verify/session).
    pub server_url: String,
    /// HTTP client for internal API calls made during request handling.
    pub client: reqwest::Client,
}

/// The one form of a request path the proxy routes, authorizes and forwards.
///
/// Folder matching is a byte-prefix test, so it must see the same path the
/// upstream will act on. A raw path carrying an encoded separator or dot
/// (`%2f`, `%5c`, `%2e`, `%00`) or a backslash is refused: an upstream that
/// decodes it would otherwise serve a gated folder through an ungated mount.
/// Dot segments are resolved, duplicate slashes collapsed, and matrix
/// parameters (`;...`) dropped, so `/./admin`, `//admin` and `/admin;x/` all
/// reach the gate that guards `/admin`.
fn normalize_path(raw: &str) -> Option<String> {
    if !raw.starts_with('/') {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%2e")
        || lower.contains("%00")
        // Encoded CR/LF/backslash: an upstream that decodes the path would
        // take them as separators or smuggle them into its own logs.
        || lower.contains("%0a")
        || lower.contains("%0d")
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_control())
    {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        let segment = segment.split(';').next().unwrap_or("");
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment),
        }
    }
    let mut path = String::with_capacity(raw.len());
    for segment in &segments {
        path.push('/');
        path.push_str(segment);
    }
    if path.is_empty() {
        path.push('/');
    } else if raw.ends_with('/') && !path.ends_with('/') {
        path.push('/');
    }
    Some(path)
}

/// True if `prefix` is a path-prefix of `path` ("/" matches everything).
/// Trailing slashes on the prefix are ignored so "/static" and "/static/" both
/// match "/static" and "/static/...".
fn path_matches(prefix: &str, path: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    if prefix.is_empty() {
        return true;
    }
    let (prefix, path) = (prefix.as_bytes(), path.as_bytes());
    path.len() >= prefix.len()
        && path[..prefix.len()].eq_ignore_ascii_case(prefix)
        && (path.len() == prefix.len() || path[prefix.len()] == b'/')
}

/// Pick the folder whose path prefix best matches `path`. `folders` must be
/// sorted by descending prefix length so the first match is the longest.
fn match_folder<'a>(folders: &'a [Folder], path: &str) -> Option<&'a Folder> {
    folders
        .iter()
        .find(|(prefix, ..)| path_matches(prefix, path))
}

/// Look up a host's folders: exact hostname first, then the single-label
/// wildcard entry ("foo.example.com" → "*.example.com"), matching TLS
/// wildcard-cert semantics. An exact binding always beats a wildcard one.
fn host_folders<'a>(
    routes: &'a HashMap<String, Vec<Folder>>,
    host: &str,
) -> Option<&'a Vec<Folder>> {
    routes.get(host).or_else(|| {
        let (_, rest) = host.split_once('.')?;
        routes.get(&format!("*.{rest}"))
    })
}

/// Reverse the request-path rewrite for a root-relative redirect Location:
/// strip the relay URL's path prefix we prepended, then re-add the folder mount
/// prefix we stripped. Inverse of the rewrite in `upstream_request_filter`.
fn rewrite_redirect_location(loc: &str, relay_prefix: &str, mount_prefix: &str) -> String {
    let mut path = loc;
    if !relay_prefix.is_empty() {
        if let Some(rest) = path.strip_prefix(relay_prefix) {
            path = if rest.is_empty() { "/" } else { rest };
        }
    }
    if !mount_prefix.is_empty() && mount_prefix != "/" {
        format!("{}{path}", mount_prefix.trim_end_matches('/'))
    } else {
        path.to_string()
    }
}

/// Normalize a mount prefix for URL building: "" for the root folder ("/" or
/// ""), otherwise the prefix without a trailing slash (e.g. "/customer").
fn mount_prefix_clean(mount: &str) -> String {
    let m = mount.trim_end_matches('/');
    if m.is_empty() {
        String::new()
    } else {
        m.to_string()
    }
}

/// Get a raw (still percent-encoded) query parameter value by name.
fn query_param(query: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=");
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(&needle))
        .map(|v| v.to_string())
}

/// True if `back` is same-origin with `host` (blocks open redirects).
fn validate_back(back: &str, host: &str) -> bool {
    back == format!("https://{host}") || back.starts_with(&format!("https://{host}/"))
}

/// Strip a folder mount prefix from a path (a folder at "/api" sees "/").
/// Trailing slashes on the prefix are ignored, so the stripped path keeps its
/// leading slash (e.g. prefix "/static/", path "/static/da/" → "/da/").
fn strip_mount_prefix(path: &str, prefix: &str) -> String {
    let prefix = prefix.trim_end_matches('/');
    if prefix.is_empty() {
        return path.to_string();
    }
    let stripped = if path.len() >= prefix.len()
        && path.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    {
        &path[prefix.len()..]
    } else {
        path
    };
    if stripped.is_empty() {
        "/".to_string()
    } else {
        stripped.to_string()
    }
}

/// How many same-named cookies a gate will try. A browser sends at most a
/// couple (e.g. one left over at another Path); anything beyond this is a
/// request trying to turn one hit into thousands of internal API calls.
const MAX_COOKIE_VALUES: usize = 4;

/// The basic-auth control paths under a gated folder.
const CGI_BASE: &str = "/cgi-harbor/basic";
/// Their name before the rename to Harbor, still accepted.
const LEGACY_CGI_BASE: &str = "/cgi-webagency/basic";

impl HarborProxy {
    /// Cookie-based basic-auth gate. Intercepts the `cgi-harbor/basic/*`
    /// control paths (login/logout/profile) and otherwise verifies the
    /// `__basic_session` cookie against the internal API, redirecting to the
    /// login dance when it's missing or not authorized for this list.
    async fn handle_basic(
        &self,
        session: &mut Session,
        host: &str,
        mount: &str,
        list_id: uuid::Uuid,
        path: &str,
    ) -> Result<bool> {
        let mp = mount_prefix_clean(mount);
        let sub = strip_mount_prefix(path, mount);
        // Sites built before the rename to Harbor link to the old
        // `cgi-webagency/basic` paths; keep answering them.
        let sub = match sub.strip_prefix(LEGACY_CGI_BASE) {
            Some(rest) => format!("{CGI_BASE}{rest}"),
            None => sub,
        };

        // JSON whoami at the cgi base path itself.
        if sub == "/cgi-harbor/basic" || sub == "/cgi-harbor/basic/" {
            return self.handle_basic_whoami(session, list_id).await;
        }
        if let Some(action) = sub.strip_prefix("/cgi-harbor/basic/") {
            return self
                .handle_basic_cgi(session, host, &mp, list_id, action)
                .await;
        }

        // Gate: verify the session cookie for this list.
        let cookies = session
            .req_header()
            .headers
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        for tok in cookie_values(cookies, "__basic_session")
            .into_iter()
            .take(MAX_COOKIE_VALUES)
        {
            if self.basic_verify_info(&tok, list_id).await.is_some() {
                return Ok(false); // authorized — pass through
            }
        }

        // Unauthorized → start the login dance at the folder's cgi entrypoint.
        let query = session
            .req_header()
            .uri
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let full = format!("https://{host}{path}{query}");
        let loc = format!(
            "https://{host}{mp}/cgi-harbor/basic/login?back={}",
            urlencoding::encode(&full)
        );
        self.send_redirect(session, &loc, None).await?;
        Ok(true)
    }

    async fn handle_basic_cgi(
        &self,
        session: &mut Session,
        host: &str,
        mp: &str,
        list_id: uuid::Uuid,
        action: &str,
    ) -> Result<bool> {
        let query = safe_path_and_query(&session.req_header().uri)
            .split_once('?')
            .map(|(_, q)| q.to_string())
            .unwrap_or_default();
        let cgi_base = format!("https://{host}{mp}/cgi-harbor/basic");
        let back = match query_param(&query, "back") {
            Some(b) => urlencoding::decode(&b).map(|c| c.into_owned()).unwrap_or(b),
            None => format!("https://{host}{mp}/"),
        };

        match action {
            "login" => {
                if let Some(token) = query_param(&query, "token") {
                    // Callback from the Harbor form: persist a session, set cookie.
                    match self.basic_create_session(&token).await {
                        Some((sess, max_age)) => {
                            let dest = if validate_back(&back, host) {
                                back
                            } else {
                                format!("https://{host}{mp}/")
                            };
                            let mut builder = cookie::Cookie::build(("__basic_session", sess))
                                .path("/")
                                .http_only(true)
                                .secure(true)
                                .same_site(cookie::SameSite::Lax);
                            if let Some(ma) = max_age {
                                builder = builder.max_age(cookie::time::Duration::seconds(ma));
                            }
                            let cookie = builder.build().to_string();
                            self.send_redirect(session, &dest, Some(&cookie)).await?;
                        }
                        None => {
                            // Handoff invalid/expired — restart the login.
                            let loc =
                                format!("{cgi_base}/login?back={}", urlencoding::encode(&back));
                            self.send_redirect(session, &loc, None).await?;
                        }
                    }
                } else {
                    // Initiate: hand off to the Harbor login form.
                    let loc = format!(
                        "https://{}/harbor/basic/{}/login?back={}&cb={}",
                        self.domain,
                        list_id,
                        urlencoding::encode(&back),
                        urlencoding::encode(&cgi_base),
                    );
                    self.send_redirect(session, &loc, None).await?;
                }
            }
            "logout" => {
                let cookies = session
                    .req_header()
                    .headers
                    .get("cookie")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if let Some(tok) = extract_cookie(cookies, "__basic_session") {
                    self.basic_logout(&tok, list_id).await;
                }
                let loc = format!(
                    "https://{}/harbor/basic/{}/logout?back={}&cb={}",
                    self.domain,
                    list_id,
                    urlencoding::encode(&back),
                    urlencoding::encode(&cgi_base),
                );
                self.send_redirect(session, &loc, None).await?;
            }
            "profile" => {
                let loc = format!(
                    "https://{}/harbor/basic/{}/profile?back={}&cb={}",
                    self.domain,
                    list_id,
                    urlencoding::encode(&back),
                    urlencoding::encode(&cgi_base),
                );
                self.send_redirect(session, &loc, None).await?;
            }
            _ => {
                let mut resp = pingora::http::ResponseHeader::build(404, None).map_err(|e| {
                    pingora::Error::because(pingora::ErrorType::InternalError, "build 404", e)
                })?;
                let _ = resp.insert_header("Content-Length", "0");
                apply_security_headers(is_tls(session), &HeaderPolicy::default(), &mut resp);
                session.write_response_header(Box::new(resp), false).await?;
                session
                    .write_response_body(Some(bytes::Bytes::new()), true)
                    .await?;
            }
        }
        Ok(true)
    }

    /// 302 redirect, optionally setting a cookie. Short-circuits the request.
    async fn send_redirect(
        &self,
        session: &mut Session,
        location: &str,
        set_cookie: Option<&str>,
    ) -> Result<()> {
        self.send_redirect_status(session, 302, location, set_cookie)
            .await
    }

    /// Redirect with an explicit status, optionally setting a cookie.
    async fn send_redirect_status(
        &self,
        session: &mut Session,
        code: u16,
        location: &str,
        set_cookie: Option<&str>,
    ) -> Result<()> {
        let mut resp = pingora::http::ResponseHeader::build(code, None).map_err(|e| {
            pingora::Error::because(pingora::ErrorType::InternalError, "build redirect", e)
        })?;
        let _ = resp.insert_header("Location", location);
        if let Some(c) = set_cookie {
            let _ = resp.insert_header("Set-Cookie", c);
        }
        let _ = resp.insert_header("Content-Length", "0");
        apply_security_headers(is_tls(session), &HeaderPolicy::default(), &mut resp);
        session.write_response_header(Box::new(resp), false).await?;
        session
            .write_response_body(Some(bytes::Bytes::new()), true)
            .await?;
        Ok(())
    }

    /// Verify a `__basic_session` cookie grants access to `list_id`. Returns
    /// `(username, list_name)` when valid, `None` otherwise. Fails closed (None)
    /// if the internal API is unreachable.
    async fn basic_verify_info(
        &self,
        token: &str,
        list_id: uuid::Uuid,
    ) -> Option<(String, Option<String>)> {
        let url = format!("{}/api/internal/basic/verify", self.server_url);
        let r = self
            .client
            .post(&url)
            .bearer_auth(&self.internal_token)
            .json(&serde_json::json!({ "session_token": token, "list_id": list_id }))
            .send()
            .await
            .ok()?;
        if !r.status().is_success() {
            return None;
        }
        let v = r.json::<serde_json::Value>().await.ok()?;
        if v.get("valid").and_then(|b| b.as_bool()) != Some(true) {
            return None;
        }
        let username = v.get("username").and_then(|x| x.as_str())?.to_string();
        let list_name = v
            .get("list_name")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        Some((username, list_name))
    }

    /// JSON identity at the cgi base path: `{username, list_id, list_name}` when
    /// signed in, else 401 `{error}`.
    async fn handle_basic_whoami(
        &self,
        session: &mut Session,
        list_id: uuid::Uuid,
    ) -> Result<bool> {
        let cookies = session
            .req_header()
            .headers
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let mut info = None;
        for tok in cookie_values(cookies, "__basic_session")
            .into_iter()
            .take(MAX_COOKIE_VALUES)
        {
            info = self.basic_verify_info(&tok, list_id).await;
            if info.is_some() {
                break;
            }
        }
        let (status, body) = match info {
            Some((username, list_name)) => (
                200u16,
                serde_json::json!({
                    "username": username,
                    "list_id": list_id,
                    "list_name": list_name,
                })
                .to_string(),
            ),
            None => (
                401u16,
                serde_json::json!({ "error": "not signed in" }).to_string(),
            ),
        };
        let bytes = bytes::Bytes::from(body);
        let mut resp = pingora::http::ResponseHeader::build(status, None).map_err(|e| {
            pingora::Error::because(
                pingora::ErrorType::InternalError,
                "build whoami response",
                e,
            )
        })?;
        let _ = resp.insert_header("Content-Type", "application/json");
        let _ = resp.insert_header("Content-Length", &bytes.len().to_string());
        apply_security_headers(is_tls(session), &HeaderPolicy::default(), &mut resp);
        session.write_response_header(Box::new(resp), false).await?;
        session.write_response_body(Some(bytes), true).await?;
        Ok(true)
    }

    /// Exchange a signed handoff token for a persisted session token.
    async fn basic_create_session(&self, handoff: &str) -> Option<(String, Option<i64>)> {
        let url = format!("{}/api/internal/basic/session", self.server_url);
        let r = self
            .client
            .post(&url)
            .bearer_auth(&self.internal_token)
            .json(&serde_json::json!({ "handoff_token": handoff }))
            .send()
            .await
            .ok()?;
        if !r.status().is_success() {
            return None;
        }
        let v = r.json::<serde_json::Value>().await.ok()?;
        let sess = v.get("session_token")?.as_str()?.to_string();
        let max_age = v.get("max_age_secs").and_then(|x| x.as_i64());
        Some((sess, max_age))
    }

    /// Drop the current list's authorization for the session's identity.
    async fn basic_logout(&self, token: &str, list_id: uuid::Uuid) {
        let url = format!("{}/api/internal/basic/logout", self.server_url);
        let _ = self
            .client
            .post(&url)
            .bearer_auth(&self.internal_token)
            .json(&serde_json::json!({ "session_token": token, "list_id": list_id }))
            .send()
            .await;
    }

    async fn handle_oidc_auth(
        &self,
        session: &mut Session,
        host: &str,
        org_id: &uuid::Uuid,
        path: &str,
        query_suffix: &str,
    ) -> Result<bool> {
        // 1. Check for existing proxy-gate cookie
        let cookies = session
            .req_header()
            .headers
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        // Every value: a stale one sent first (another Path, an old org) must
        // not hide the valid one, or the gate redirects forever.
        if cookie_values(cookies, "__proxy_gate")
            .iter()
            .take(MAX_COOKIE_VALUES)
            .any(|v| self.validate_gate_cookie(v, org_id))
        {
            return Ok(false); // valid session
        }

        // 2. Check for ?__pg_token= callback from proxy-gate
        let path_query = format!("{path}{query_suffix}");
        if let Some((sig, oid, exp_ts)) = parse_gate_params(&path_query) {
            if let Ok(expected_org) = uuid::Uuid::parse_str(&oid) {
                if &expected_org == org_id && self.verify_hmac(&expected_org, exp_ts, &sig) {
                    let now = chrono::Utc::now().timestamp();
                    if exp_ts > now {
                        // Valid gate token — set cookie and redirect to clean URL
                        let clean_url = strip_gate_params(&path_query);
                        let cookie_value = self.make_gate_cookie(org_id);
                        let gate_cookie = cookie::Cookie::build(("__proxy_gate", cookie_value))
                            .path("/")
                            .http_only(true)
                            .secure(true)
                            .same_site(cookie::SameSite::Lax)
                            .max_age(cookie::time::Duration::seconds(86400))
                            .build()
                            .to_string();
                        let location = format!("https://{host}{clean_url}");
                        self.send_redirect(session, &location, Some(&gate_cookie))
                            .await?;
                        return Ok(true);
                    }
                }
            }
        }

        // 3. Redirect to Harbor OIDC login
        let return_url = format!("https://{host}{path_query}");
        let encoded = urlencoding::encode(&return_url);
        let redirect_url = format!(
            "https://{}/proxy-gate?return_url={encoded}",
            self.domain
        );
        self.send_redirect(session, &redirect_url, None).await?;
        Ok(true)
    }

    fn verify_hmac(&self, org_id: &uuid::Uuid, expiry_ts: i64, sig: &str) -> bool {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let msg = format!("proxy-gate:{org_id}:{expiry_ts}");
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(self.internal_token.as_bytes()) else {
            return false;
        };
        mac.update(msg.as_bytes());
        let expected = hex::encode(mac.finalize().into_bytes());
        constant_time_eq(&expected, sig)
    }

    fn make_gate_cookie(&self, org_id: &uuid::Uuid) -> String {
        let expiry_ts = chrono::Utc::now().timestamp() + 86400; // 24 hours
        let sig = {
            use hmac::{Hmac, Mac};
            use sha2::Sha256;
            let msg = format!("proxy-gate:{org_id}:{expiry_ts}");
            let mut mac = Hmac::<Sha256>::new_from_slice(self.internal_token.as_bytes()).unwrap();
            mac.update(msg.as_bytes());
            hex::encode(mac.finalize().into_bytes())
        };
        format!("{sig}:{org_id}:{expiry_ts}")
    }

    fn validate_gate_cookie(&self, cookie_val: &str, expected_org_id: &uuid::Uuid) -> bool {
        // Format: {sig}:{org_id}:{expiry_ts}
        let parts: Vec<&str> = cookie_val.splitn(3, ':').collect();
        if parts.len() != 3 {
            return false;
        }
        let (sig, oid_str, exp_str) = (parts[0], parts[1], parts[2]);
        let Ok(org_id) = uuid::Uuid::parse_str(oid_str) else {
            return false;
        };
        let Ok(expiry_ts) = exp_str.parse::<i64>() else {
            return false;
        };

        if &org_id != expected_org_id {
            return false;
        }
        let now = chrono::Utc::now().timestamp();
        if expiry_ts <= now {
            return false;
        }
        self.verify_hmac(&org_id, expiry_ts, sig)
    }
}

#[async_trait]
impl ProxyHttp for HarborProxy {
    type CTX = RequestCtx;

    fn new_ctx(&self) -> Self::CTX {
        RequestCtx::default()
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        // Only the HTTP/3 listener lets CONNECT through to here, for
        // WebTransport; anything else gets what Pingora answers on TCP.
        let webtransport = crate::webtransport::is_webtransport_connect(session.req_header());
        if session.req_header().method == http::Method::CONNECT && !webtransport {
            session.respond_error(405).await?;
            return Ok(true);
        }

        let host = extract_host(session);
        // One path for routing, authorization and forwarding: folder matching
        // is a byte-prefix test, so it has to see what the upstream will act
        // on. Ambiguous raw paths are refused rather than guessed at.
        let Some(req_path) = normalize_path(session.req_header().uri.path()) else {
            let lang = accept_lang(session);
            let html = plan_ai_html::error_page(lang, "error-title", "error-body");
            write_html(session, 400, html).await?;
            return Ok(true);
        };
        ctx.path = req_path.clone();
        let query_suffix = session
            .req_header()
            .uri
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();

        // Intercept .well-known/harbor.json on any routed host (before auth)
        if req_path == "/.well-known/harbor.json" {
            let body = b"{\"service\":\"harbor-proxy\"}";
            let mut resp = pingora::http::ResponseHeader::build(200, None).map_err(|e| {
                pingora::Error::because(pingora::ErrorType::InternalError, "build 200 response", e)
            })?;
            let _ = resp.insert_header("Content-Type", "application/json");
            let _ = resp.insert_header("Content-Length", &body.len().to_string());
            session.write_response_header(Box::new(resp), false).await?;
            session
                .write_response_body(Some(bytes::Bytes::from_static(body)), true)
                .await?;
            return Ok(true);
        }

        // Harbor's old hostnames: the same scheme, path and query on `domain`,
        // before any routing (they have no routes of their own).
        if self.redirect_domains.contains(&host) {
            let location = domain_redirect_location(
                is_tls(session),
                &self.domain,
                &format!("{req_path}{query_suffix}"),
            );
            self.send_redirect_status(session, 308, &location, None)
                .await?;
            return Ok(true);
        }

        // No route for this host at all → friendly "unknown domain" page (or a
        // "starting up" page if the route table hasn't populated yet).
        let host_state = {
            let routes = self.routes.load();
            if routes.is_empty() {
                HostState::Starting
            } else if host_folders(&routes, &host).is_some() {
                HostState::Known
            } else {
                HostState::Unknown
            }
        };
        match host_state {
            HostState::Starting => {
                let lang = accept_lang(session);
                let html = plan_ai_html::error_page(lang, "starting-title", "starting-body");
                write_html(session, 503, html).await?;
                return Ok(true);
            }
            HostState::Unknown => {
                let lang = accept_lang(session);
                let html =
                    plan_ai_html::error_page(lang, "unknown-host-title", "unknown-host-body");
                write_html(session, 404, html).await?;
                return Ok(true);
            }
            HostState::Known => {}
        }

        // Tarball uploads to the deploy API can stream for many minutes. The
        // default downstream read timeout (60s) would abort them mid-upload, so
        // give these requests up to an hour — on Harbor's own host only, so a
        // tenant (or an unknown host) cannot hold a connection open either.
        if host == self.domain
            && req_path.starts_with("/api/v1/deploy/")
            && session.req_header().method == http::Method::POST
        {
            session.set_read_timeout(Some(std::time::Duration::from_secs(3600)));
        }

        // Plain HTTP is only there to get the visitor onto TLS: a static update
        // feed served in the clear is an attacker-editable manifest. Unknown
        // hosts fall through above, since we hold no certificate to send them
        // to; the reachability marker is answered before this point.
        if !is_tls(session) {
            let location = https_redirect_location(&host, &format!("{req_path}{query_suffix}"));
            self.send_redirect_status(session, 301, &location, None)
                .await?;
            return Ok(true);
        }

        // Clone the matched folder so we don't hold the routes guard across
        // awaits. The match (and therefore the gate) is stored in the context:
        // upstream_peer must not re-match against a table that may have been
        // reloaded since, or a request could be authorized as one folder and
        // proxied to another.
        let (mount, auth, quic_upstream) = {
            let routes = self.routes.load();
            match host_folders(&routes, &host).and_then(|f| match_folder(f, &req_path)) {
                Some((mount, route, auth, headers, quic_upstream)) => {
                    ctx.headers = headers.clone();
                    ctx.mount_prefix = mount.clone();
                    ctx.route = Some(route.clone());
                    (mount.clone(), auth.clone(), quic_upstream.clone())
                }
                None if webtransport => {
                    session.respond_error(404).await?;
                    return Ok(true);
                }
                None => return Ok(false), // unmatched path → 404 via fail_to_proxy
            }
        };

        let blocked = match &auth {
            AuthMode::None => false,
            AuthMode::Deny => {
                tracing::error!(host = %host, path = %req_path, "route has no usable auth mode; refusing");
                session.respond_error(403).await?;
                return Ok(true);
            }
            AuthMode::Basic { list_id } => {
                self.handle_basic(session, &host, &mount, *list_id, &req_path)
                    .await?
            }
            AuthMode::Oidc { org_id } => {
                self.handle_oidc_auth(session, &host, org_id, &req_path, &query_suffix)
                    .await?
            }
        };
        if blocked {
            return Ok(true);
        }

        // A WebTransport session that got this far is relayed by the QUIC
        // listener, not proxied: mark it with its target and answer nothing
        // here (crate::webtransport). Folders without a QUIC upstream don't
        // offer WebTransport.
        if webtransport {
            let Some(upstream) = quic_upstream else {
                session.respond_error(501).await?;
                return Ok(true);
            };
            let path = format!(
                "{}{}",
                strip_mount_prefix(&req_path, &mount),
                query_suffix
            );
            session
                .req_header_mut()
                .extensions
                .insert(crate::webtransport::WebTransportTarget { upstream, path });
            return Ok(true);
        }
        Ok(false)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        // The folder was chosen (and its gate run) in `request_filter`; reuse
        // that choice. Re-matching here could pick a different folder after a
        // route reload — authorizing one route and proxying to another.
        let Some(route) = ctx.route.clone() else {
            return Err(pingora::Error::because(
                pingora::ErrorType::HTTPStatus(404),
                "no route for this request",
                pingora::Error::new(pingora::ErrorType::InternalError),
            ));
        };
        match route {
            Route::Direct(upstream) => Ok(Box::new(HttpPeer::new(
                upstream.as_str(),
                false,
                String::new(),
            ))),
            Route::Relay {
                upstream,
                url,
                relay_host,
                tls,
                sni,
                proxy_token,
                passthrough_host,
                basic_authorization,
                client_cert,
            } => {
                // Store relay info in context for upstream_request_filter
                let path_prefix = url
                    .strip_prefix("https://")
                    .or_else(|| url.strip_prefix("http://"))
                    .and_then(|s| {
                        let after_host = s.find('/').map(|i| &s[i..]).unwrap_or("");
                        if after_host.is_empty() || after_host == "/" {
                            None
                        } else {
                            Some(after_host.trim_end_matches('/').to_string())
                        }
                    })
                    .unwrap_or_default();

                ctx.relay = Some(RelayCtx {
                    host: relay_host.clone(),
                    proxy_token: proxy_token.clone(),
                    path_prefix,
                    passthrough_host,
                    basic_authorization: basic_authorization.clone(),
                });

                let mut peer = HttpPeer::new(upstream.as_str(), tls, sni.clone());
                peer.client_cert_key = client_cert.clone();
                Ok(Box::new(peer))
            }
            Route::StaticOrigin {
                upstream,
                webspace_id,
            } => {
                ctx.origin_static = Some(webspace_id);
                Ok(Box::new(HttpPeer::new(
                    upstream.as_str(),
                    false,
                    String::new(),
                )))
            }
        }
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut pingora::http::RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        // Stamp the real client IP. We're the edge, so overwrite (don't append)
        // any client-supplied X-Forwarded-For to stop spoofing — the Harbor
        // server trusts this header to key brute-force protection per subnet.
        if let Some(addr) = session.client_addr().and_then(|a| a.as_inet()) {
            let _ = upstream_request.insert_header("x-forwarded-for", addr.ip().to_string());
        }
        // Same for scheme and host: TLS ends here, so without these an
        // upstream rebuilds its URL as http:// and rejects the browser's
        // https Origin (Astro's CSRF check 403s uploads on cms-agent).
        let proto = if is_tls(session) { "https" } else { "http" };
        let _ = upstream_request.insert_header("x-forwarded-proto", proto);
        let host = extract_host(session);
        if !host.is_empty() {
            let _ = upstream_request.insert_header("x-forwarded-host", &host);
        }

        // Forward the path the folder match and the gate saw, not the raw one:
        // the two must agree or an upstream can normalize its way past a gate.
        let query = upstream_request
            .uri
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        if let Ok(uri) = format!("{}{query}", ctx.path).parse() {
            upstream_request.set_uri(uri);
        }

        // Strip the folder mount prefix so a folder mounted at /api sees "/".
        if !ctx.mount_prefix.is_empty() && ctx.mount_prefix != "/" {
            let stripped = strip_mount_prefix(upstream_request.uri.path(), &ctx.mount_prefix);
            let query = upstream_request
                .uri
                .query()
                .map(|q| format!("?{q}"))
                .unwrap_or_default();
            if let Ok(uri) = format!("{stripped}{query}").parse() {
                upstream_request.set_uri(uri);
            }
        }

        // Direct/static routes: the upstream sees a `Host` that names the host
        // the edge routed on. A valid `host:port` is kept as sent; anything
        // else (userinfo, a second colon, control characters) is replaced with
        // the routed hostname, so the proxy and the app cannot disagree on the
        // authority. Relay routes rewrite Host below; a passthrough tunnel
        // deliberately keeps the visitor's.
        if ctx.relay.is_none() && !host.is_empty() {
            // Inspect the header Pingora will actually send (for HTTP/2 it is
            // synthesised from `:authority`, port included).
            let raw = upstream_request
                .headers
                .get("host")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let bytes = raw.as_bytes();
            let keep = bytes.len() >= host.len()
                && bytes[..host.len()].eq_ignore_ascii_case(host.as_bytes())
                && (bytes.len() == host.len()
                    || (bytes[host.len()] == b':'
                        && bytes[host.len() + 1..].iter().all(u8::is_ascii_digit)));
            if !keep {
                let _ = upstream_request.insert_header("host", &host);
            }
        }

        // Static folder served by the Harbor origin: keep the Host header
        // (passthrough) and tell the server which webspace to serve, trusted via
        // the internal token.
        if let Some(webspace_id) = &ctx.origin_static {
            let _ = upstream_request.insert_header("x-harbor-webspace", webspace_id);
            let _ =
                upstream_request.insert_header("x-harbor-internal-token", &self.internal_token);
        }

        if let Some(relay) = &ctx.relay {
            // Rewrite Host header to the relay hostname, unless the folder
            // opted into passing the visitor's Host through.
            if !relay.passthrough_host {
                upstream_request
                    .insert_header("host", &relay.host)
                    .map_err(|e| {
                        pingora::Error::because(
                            pingora::ErrorType::InternalError,
                            "failed to set host header",
                            e,
                        )
                    })?;
            }

            // Inject proxy token (if present — relay type has one, tunnel type doesn't)
            if !relay.proxy_token.is_empty() {
                upstream_request
                    .insert_header("x-proxy-token", &relay.proxy_token)
                    .map_err(|e| {
                        pingora::Error::because(
                            pingora::ErrorType::InternalError,
                            "failed to set proxy token header",
                            e,
                        )
                    })?;
            }

            // Basic-auth credential toward the tunnel upstream (replaces any
            // client-supplied Authorization so visitors can't override it).
            if let Some(authz) = &relay.basic_authorization {
                upstream_request
                    .insert_header("authorization", authz)
                    .map_err(|e| {
                        pingora::Error::because(
                            pingora::ErrorType::InternalError,
                            "failed to set authorization header",
                            e,
                        )
                    })?;
            }

            // Prepend path prefix if the relay URL had a path
            if !relay.path_prefix.is_empty() {
                let original_path = upstream_request.uri.path().to_string();
                let query = upstream_request
                    .uri
                    .query()
                    .map(|q| format!("?{q}"))
                    .unwrap_or_default();
                let new_uri = format!("{}{}{}", relay.path_prefix, original_path, query);
                if let Ok(uri) = new_uri.parse() {
                    upstream_request.set_uri(uri);
                }
            }
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut pingora::http::ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        // Every proxied response carries the edge's headers, whatever the
        // upstream app did or did not set.
        apply_security_headers(is_tls(session), &ctx.headers, upstream_response);

        // Redirects: upstream issues an absolute path in its own path space, but
        // the request path was rewritten on the way out (mount prefix stripped,
        // relay path prefix prepended). Reverse that transform so the browser
        // gets a Location that resolves under this folder.
        if !upstream_response.status.is_redirection() {
            return Ok(());
        }
        let Some(loc) = upstream_response
            .headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
        else {
            return Ok(());
        };
        // Only rewrite root-relative paths ("/x"); leave "//host", full URLs,
        // and relative paths alone.
        if !loc.starts_with('/') || loc.starts_with("//") {
            return Ok(());
        }

        let relay_prefix = ctx
            .relay
            .as_ref()
            .map(|r| r.path_prefix.as_str())
            .unwrap_or("");
        let rewritten = rewrite_redirect_location(&loc, relay_prefix, &ctx.mount_prefix);

        if rewritten != loc {
            let _ = upstream_response.insert_header("location", &rewritten);
        }
        Ok(())
    }

    /// Render a localized HTML page for fatal errors (e.g. a 502 when the relay
    /// or upstream can't be reached, or a 404 for an unmatched path) instead of
    /// Pingora's plain default error body.
    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &pingora::Error,
        _ctx: &mut Self::CTX,
    ) -> pingora::proxy::FailToProxy
    where
        Self::CTX: Send + Sync,
    {
        use pingora::{ErrorSource, ErrorType};
        let code: u16 = match e.etype() {
            ErrorType::HTTPStatus(c) => *c,
            _ => match e.esource() {
                ErrorSource::Upstream => 502,
                ErrorSource::Downstream => match e.etype() {
                    ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed => 0, // downstream already gone
                    _ => 400,
                },
                ErrorSource::Internal | ErrorSource::Unset => 500,
            },
        };

        if code > 0 {
            let lang = accept_lang(session);
            let (title_key, body_key) = match code {
                404 => ("not-found-title", "not-found-body"),
                502 | 503 | 504 => ("unreachable-title", "unreachable-body"),
                _ => ("error-title", "error-body"),
            };
            let html = plan_ai_html::error_page(lang, title_key, body_key);
            if write_html(session, code, html).await.is_err() {
                let _ = session.respond_error(code).await;
            }
        }

        pingora::proxy::FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }
}

/// Whether the visitor's connection is TLS. HSTS is only honoured on a secure
/// transport (RFC 6797 §7.2), so this decides whether to send it at all.
fn is_tls(session: &Session) -> bool {
    session.digest().is_some_and(|d| d.ssl_digest.is_some())
}

/// Transport, framing and metadata headers every response carries, including
/// the ones this proxy renders itself (no upstream to set them).
///
/// The edge is the last hop that a hosted app cannot override, so these are
/// applied here rather than per webspace. CSP is *appended* rather than
/// inserted: browsers intersect multiple policies, so a webspace's own CSP
/// keeps working while framing stays blocked. `X-Frame-Options` is only set
/// when the app left it out — duplicate XFO headers are not intersected,
/// browsers disagree on which one wins.
///
/// A folder can turn the set off, or name who may frame it (`policy`, set in
/// the Harbor UI). An app that names its own `frame-ancestors` has decided
/// that itself and gets no framing default either: an appended `'none'` would
/// intersect its list away, and browsers ignore XFO next to `frame-ancestors`
/// anyway. The CMS relies on this — its branch previews are iframes in the
/// CMS itself.
fn apply_security_headers(
    tls: bool,
    policy: &HeaderPolicy,
    resp: &mut pingora::http::ResponseHeader,
) {
    // An upstream's own Server banner is a build fingerprint (e.g. a container's
    // nginx version); the edge answers, so it is not passed through.
    let _ = resp.remove_header("server");
    // Which protocols reach this host is the edge's to say, not the app's: an
    // upstream's own Alt-Svc would name ports the visitor cannot use. HTTPS
    // answers advertise HTTP/3 once the QUIC listener is up.
    let _ = resp.remove_header("alt-svc");
    if tls && let Some(alt_svc) = crate::quic::alt_svc() {
        let _ = resp.insert_header("Alt-Svc", alt_svc);
    }
    if !policy.enabled {
        return;
    }
    if tls {
        let _ = resp.insert_header(
            "Strict-Transport-Security",
            "max-age=63072000; includeSubDomains",
        );
    }
    let _ = resp.insert_header("X-Content-Type-Options", "nosniff");
    let _ = resp.insert_header("Referrer-Policy", "strict-origin-when-cross-origin");
    let app_frames = resp
        .headers
        .get_all("content-security-policy")
        .iter()
        .any(|v| v.to_str().is_ok_and(names_frame_ancestors));
    if app_frames {
        return;
    }
    match &policy.frame_ancestors {
        Some(sources) => {
            let _ = resp.append_header(
                "Content-Security-Policy",
                format!("frame-ancestors {sources}"),
            );
        }
        None => {
            if !resp.headers.contains_key("x-frame-options") {
                let _ = resp.insert_header("X-Frame-Options", "DENY");
            }
            let _ = resp.append_header("Content-Security-Policy", "frame-ancestors 'none'");
        }
    }
}

/// Whether a CSP header value carries a `frame-ancestors` directive.
fn names_frame_ancestors(csp: &str) -> bool {
    csp.split(';').any(|d| {
        d.split_ascii_whitespace()
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case("frame-ancestors"))
    })
}

/// Where a request for a redirect domain is sent: the same scheme, path and
/// query on Harbor's `domain`. `path_and_query` is the normalized path.
fn domain_redirect_location(tls: bool, domain: &str, path_and_query: &str) -> String {
    let scheme = if tls { "https" } else { "http" };
    format!("{scheme}://{domain}{path_and_query}")
}

/// Where a plain-HTTP request is sent: the same path and query on HTTPS.
fn https_redirect_location(host: &str, path_and_query: &str) -> String {
    format!("https://{host}{path_and_query}")
}

/// Extract path+query from a URI, handling both origin-form (`/path?q=1`)
/// and absolute-form (`https://host/path?q=1`) that Pingora may produce.
fn safe_path_and_query(uri: &http::Uri) -> String {
    if let Some(pq) = uri.path_and_query() {
        return pq.to_string();
    }
    // Absolute-form URI — path_and_query() returns None, reconstruct manually
    let path = uri.path();
    match uri.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    }
}

/// Pick the UI language from the request's Accept-Language header.
fn accept_lang(session: &Session) -> plan_ai_html::Lang {
    plan_ai_html::Lang::from_accept_language(
        session
            .req_header()
            .headers
            .get("accept-language")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
    )
}

/// Write a self-contained HTML response and finish the request.
async fn write_html(session: &mut Session, code: u16, html: String) -> Result<()> {
    let bytes = bytes::Bytes::from(html);
    let mut resp = pingora::http::ResponseHeader::build(code, None).map_err(|e| {
        pingora::Error::because(pingora::ErrorType::InternalError, "build html response", e)
    })?;
    let _ = resp.insert_header("Content-Type", "text/html; charset=utf-8");
    let _ = resp.insert_header("Content-Length", &bytes.len().to_string());
    apply_security_headers(is_tls(session), &HeaderPolicy::default(), &mut resp);
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(bytes), true).await?;
    Ok(())
}

/// Extract the hostname from a request, handling both HTTP/1.1 Host header
/// and HTTP/2 :authority pseudo-header. Strips port if present.
fn extract_host(session: &Session) -> String {
    let raw = session
        .req_header()
        .headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .or_else(|| session.req_header().uri.host())
        .unwrap_or("");
    raw.split(':').next().unwrap_or(raw).to_lowercase()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes()
        .iter()
        .zip(b.as_bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// First value for a cookie name in a `Cookie` request header.
fn extract_cookie(header: &str, name: &str) -> Option<String> {
    cookie_values(header, name).into_iter().next()
}

/// All values for a cookie name. A browser can send several same-named cookies
/// (e.g. one left over at a different Path); the gate must try each. Parsed with
/// the `cookie` crate at the header boundary (Pingora exposes plain header strs).
fn cookie_values(header: &str, name: &str) -> Vec<String> {
    cookie::Cookie::split_parse(header)
        .filter_map(Result::ok)
        .filter(|c| c.name() == name)
        .map(|c| c.value().to_string())
        .collect()
}

/// Parse gate params from a URI query string.
/// Returns (sig, org_id, expiry_ts) if all three params are present.
fn parse_gate_params(uri: &str) -> Option<(String, String, i64)> {
    let query = uri.split('?').nth(1)?;
    let mut sig = None;
    let mut oid = None;
    let mut exp = None;
    for pair in query.split('&') {
        if let Some(val) = pair.strip_prefix("__pg_token=") {
            sig = Some(val.to_string());
        } else if let Some(val) = pair.strip_prefix("__pg_oid=") {
            oid = Some(val.to_string());
        } else if let Some(val) = pair.strip_prefix("__pg_exp=") {
            exp = val.parse::<i64>().ok();
        }
    }
    Some((sig?, oid?, exp?))
}

/// Strip gate params from a URI, preserving other query params.
fn strip_gate_params(uri: &str) -> String {
    let (path, query) = match uri.split_once('?') {
        Some((p, q)) => (p, q),
        None => return uri.to_string(),
    };
    let remaining: Vec<&str> = query
        .split('&')
        .filter(|p| {
            !p.starts_with("__pg_token=")
                && !p.starts_with("__pg_oid=")
                && !p.starts_with("__pg_exp=")
        })
        .collect();
    if remaining.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", remaining.join("&"))
    }
}

impl HarborProxy {
    pub fn new(
        cfg: &crate::config::ProxyConfig,
        routes: Arc<ArcSwap<HashMap<String, Vec<Folder>>>>,
    ) -> Self {
        let internal_token = cfg.internal_token().trim().to_string();
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .expect("failed to build internal API client");
        HarborProxy {
            routes,
            domain: cfg.domain.clone(),
            redirect_domains: cfg
                .redirect_domains
                .iter()
                .map(|d| d.to_lowercase())
                .collect(),
            internal_token,
            server_url: cfg.server_url.trim_end_matches('/').to_string(),
            client,
        }
    }
}

/// Build the Pingora HTTP proxy service with BoringSSL TLS and dynamic SNI.
pub fn build_service(
    server_conf: &Arc<pingora::server::configuration::ServerConf>,
    cfg: &crate::config::ProxyConfig,
    proxy: HarborProxy,
    cert_store: Arc<crate::cert_store::CertStore>,
) -> pingora::services::listening::Service<pingora::proxy::HttpProxy<HarborProxy>> {
    let mut svc = http_proxy_service(server_conf, proxy);

    svc.add_tcp(&cfg.http_addr);

    let callback = crate::cert_store::CertStoreCallback(cert_store);
    let mut tls_settings = pingora::listeners::tls::TlsSettings::with_callbacks(Box::new(callback))
        .expect("failed to create TLS settings");
    tls_settings.enable_h2();
    svc.add_tls_with_settings(&cfg.https_addr, None, tls_settings);

    svc
}

#[cfg(test)]
mod tests {
    use super::{
        apply_security_headers, domain_redirect_location, host_folders, HeaderPolicy,
        https_redirect_location, rewrite_redirect_location,
    };

    #[test]
    fn redirect_domain_keeps_scheme_path_and_query() {
        let loc = |tls: bool, pq: &str| domain_redirect_location(tls, "harbor.plan.ai", pq);
        assert_eq!(
            loc(true, "/harbor/basic/profile?x=1"),
            "https://harbor.plan.ai/harbor/basic/profile?x=1"
        );
        assert_eq!(loc(false, "/"), "http://harbor.plan.ai/");
        assert_eq!(
            loc(true, "/api/v1?a=b"),
            "https://harbor.plan.ai/api/v1?a=b"
        );
    }

    #[test]
    fn https_redirect_keeps_path_and_query() {
        let loc = |pq: &str| https_redirect_location("feeds.example.com", pq);
        assert_eq!(
            loc("/manifest.json?channel=test"),
            "https://feeds.example.com/manifest.json?channel=test"
        );
        assert_eq!(loc("/"), "https://feeds.example.com/");
    }

    #[test]
    fn paths_are_normalized_before_matching() {
        // One form for every folder: an ungated mount must not become a way
        // into a gated one because the upstream normalizes differently.
        for (raw, want) in [
            ("/", "/"),
            ("//admin/users", "/admin/users"),
            ("/./admin", "/admin"),
            ("/x/../admin/users", "/admin/users"),
            ("/admin;jsessionid=1/users", "/admin/users"),
            ("/a//b/", "/a/b/"),
            ("/../admin", "/admin"),
            ("/%41%42", "/%41%42"),
        ] {
            assert_eq!(super::normalize_path(raw).as_deref(), Some(want), "{raw}");
        }
        // Ambiguous targets are refused, not guessed at.
        for raw in [
            "/x/%2e%2e/admin",
            "/admin%2fusers",
            "/admin%5cusers",
            "/a%00b",
            "/a\\b",
            "/a%0Ab",
            "admin",
        ] {
            assert_eq!(super::normalize_path(raw), None, "{raw}");
        }
    }

    #[test]
    fn a_prefix_match_is_case_insensitive_and_boundary_aware() {
        use super::{match_folder, path_matches, strip_mount_prefix, AuthMode, Folder, Route};
        assert!(path_matches("/admin", "/admin"));
        assert!(path_matches("/admin", "/admin/users"));
        assert!(path_matches("/admin", "/ADMIN/users"));
        assert!(!path_matches("/admin", "/administrator"));
        assert!(path_matches("/", "/anything"));
        assert_eq!(strip_mount_prefix("/ADMIN/users", "/admin"), "/users");
        assert_eq!(strip_mount_prefix("/admin", "/admin"), "/");

        let folder = |prefix: &str| -> Vec<Folder> {
            vec![(prefix.into(), Route::Direct(prefix.into()), AuthMode::None, Default::default(), None)]
        };
        let folders = folder("/admin");
        assert!(match_folder(&folders, "/ADMIN/users").is_some());
        assert!(match_folder(&folders, "/administrator").is_none());
    }

    #[test]
    fn security_headers_are_added_on_tls() {
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        apply_security_headers(true, &HeaderPolicy::default(), &mut resp);
        assert_eq!(
            resp.headers.get("strict-transport-security").unwrap(),
            "max-age=63072000; includeSubDomains"
        );
        assert_eq!(
            resp.headers.get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers.get("referrer-policy").unwrap(),
            "strict-origin-when-cross-origin"
        );
        assert_eq!(resp.headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            resp.headers.get("content-security-policy").unwrap(),
            "frame-ancestors 'none'"
        );
    }

    #[test]
    fn security_headers_skip_hsts_off_tls() {
        // Browsers ignore STS over plain HTTP (RFC 6797 §7.2).
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        apply_security_headers(false, &HeaderPolicy::default(), &mut resp);
        assert!(resp.headers.get("strict-transport-security").is_none());
        assert_eq!(
            resp.headers.get("x-content-type-options").unwrap(),
            "nosniff"
        );
    }

    #[test]
    fn app_frame_ancestors_replaces_the_framing_defaults() {
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header(
            "Content-Security-Policy",
            "default-src 'self'; Frame-Ancestors https://cms.example.com",
        )
        .unwrap();
        apply_security_headers(true, &HeaderPolicy::default(), &mut resp);
        let csp: Vec<_> = resp
            .headers
            .get_all("content-security-policy")
            .iter()
            .collect();
        assert_eq!(csp.len(), 1);
        assert!(resp.headers.get("x-frame-options").is_none());
        // A directive whose name merely contains the word does not count.
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Content-Security-Policy", "x-frame-ancestors *")
            .unwrap();
        apply_security_headers(true, &HeaderPolicy::default(), &mut resp);
        assert_eq!(resp.headers.get("x-frame-options").unwrap(), "DENY");
    }

    #[test]
    fn folder_policy_can_drop_the_headers_or_allow_framing() {
        let off = HeaderPolicy {
            enabled: false,
            frame_ancestors: None,
        };
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Server", "nginx").unwrap();
        apply_security_headers(true, &off, &mut resp);
        assert!(resp.headers.get("strict-transport-security").is_none());
        assert!(resp.headers.get("x-frame-options").is_none());
        assert!(resp.headers.get("content-security-policy").is_none());
        // The banner goes regardless.
        assert!(resp.headers.get("server").is_none());

        let framed = HeaderPolicy {
            enabled: true,
            frame_ancestors: Some("https://cms.example.com".into()),
        };
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        apply_security_headers(true, &framed, &mut resp);
        assert!(resp.headers.get("x-frame-options").is_none());
        assert_eq!(
            resp.headers.get("content-security-policy").unwrap(),
            "frame-ancestors https://cms.example.com"
        );
        assert!(resp.headers.get("strict-transport-security").is_some());
    }

    #[test]
    fn upstream_server_banner_is_stripped() {
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Server", "nginx/1.28.3 (Ubuntu)")
            .unwrap();
        apply_security_headers(true, &HeaderPolicy::default(), &mut resp);
        assert!(resp.headers.get("server").is_none());
    }

    #[test]
    fn upstream_alt_svc_is_dropped() {
        // No QUIC listener in unit tests, so nothing replaces it either.
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Alt-Svc", "h3=\":8443\"; ma=60").unwrap();
        apply_security_headers(true, &HeaderPolicy { enabled: false, frame_ancestors: None }, &mut resp);
        assert!(resp.headers.get("alt-svc").is_none());
    }

    #[test]
    fn app_csp_and_xfo_are_kept() {
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Content-Security-Policy", "default-src 'self'")
            .unwrap();
        resp.insert_header("X-Frame-Options", "SAMEORIGIN").unwrap();
        apply_security_headers(true, &HeaderPolicy::default(), &mut resp);
        // Two CSP headers are intersected by browsers: the app's policy still
        // applies and framing is blocked.
        let csp: Vec<_> = resp
            .headers
            .get_all("content-security-policy")
            .iter()
            .collect();
        assert_eq!(csp.len(), 2);
        assert!(csp.iter().any(|v| **v == *"frame-ancestors 'none'"));
        assert!(csp.iter().any(|v| **v == *"default-src 'self'"));
        // A single XFO survives — no duplicate to disagree over.
        let xfo: Vec<_> = resp.headers.get_all("x-frame-options").iter().collect();
        assert_eq!(xfo.len(), 1);
        assert_eq!(xfo[0], "SAMEORIGIN");
    }

    #[test]
    fn redirect_location_rewrite() {
        // Mount at /customer, no relay path prefix: re-add the mount.
        assert_eq!(
            rewrite_redirect_location("/chat/login", "", "/customer"),
            "/customer/chat/login"
        );
        // Relay URL has a /v1 path prefix: strip it, then add the mount.
        assert_eq!(
            rewrite_redirect_location("/v1/chat/login", "/v1", "/customer"),
            "/customer/chat/login"
        );
        // Relay prefix maps to root.
        assert_eq!(
            rewrite_redirect_location("/v1", "/v1", "/customer"),
            "/customer/"
        );
        // Root mount: unchanged.
        assert_eq!(
            rewrite_redirect_location("/chat/login", "", "/"),
            "/chat/login"
        );
        // Redirect outside the relay prefix: best-effort, just add the mount.
        assert_eq!(
            rewrite_redirect_location("/other", "/v1", "/customer"),
            "/customer/other"
        );
    }

    #[test]
    fn wildcard_host_lookup() {
        use super::{AuthMode, Folder, Route};
        use std::collections::HashMap;

        let folder =
            |tag: &str| -> Vec<Folder> {
                vec![(tag.into(), Route::Direct(tag.into()), AuthMode::None, Default::default(), None)]
            };
        let mut routes: HashMap<String, Vec<Folder>> = HashMap::new();
        routes.insert("www.example.com".into(), folder("exact"));
        routes.insert("*.example.com".into(), folder("wild"));

        let tag = |host: &str| host_folders(&routes, host).map(|f| f[0].0.as_str());
        // Exact binding beats the wildcard.
        assert_eq!(tag("www.example.com"), Some("exact"));
        // Unbound subdomain falls back to the wildcard.
        assert_eq!(tag("foo.example.com"), Some("wild"));
        // Single-label only: deeper names don't match (mirrors TLS cert rules).
        assert_eq!(tag("a.b.example.com"), None);
        // The apex is not covered by "*".
        assert_eq!(tag("example.com"), None);
        assert_eq!(tag("other.org"), None);
    }
}
