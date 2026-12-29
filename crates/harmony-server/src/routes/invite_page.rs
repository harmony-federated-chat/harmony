// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The invite link for people without an account: `/invite/<code>/signup` (and `/invite/<code>`
//! on a server without the web client, which otherwise opens there and links here) shows what
//! the invite is for and, where this server allows it, offers to create an account
//! (`HARMONY_ALLOW_INVITE_SIGNUPS`). The
//! button asks the identity provider for a single-use signup token and sends the browser to
//! its signup page. See `signup` and docs/architecture.md.

use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::atomic::Ordering,
};

use axum::{
    extract::{ConnectInfo, Path, Request, State},
    http::{Extensions, HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};

use crate::{
    AppState,
    chat::now_ms,
    error::{ApiError, ErrorCode},
    signup::{PER_INVITE_PER_HOUR, PER_IP_PER_HOUR, TOKEN_TTL},
};

const HOUR: std::time::Duration = std::time::Duration::from_secs(3600);

/// `kind, community_id, inviter, expires_at, max_uses, uses` of an invite.
type InviteRow = (
    String,
    Option<String>,
    String,
    Option<i64>,
    Option<i32>,
    i32,
);

struct Invite {
    kind: String,
    community_id: Option<String>,
    inviter: String,
    expires_at: Option<i64>,
    max_uses: Option<i32>,
    uses: i32,
}

/// What the page says about a valid invite.
struct Subject {
    /// "the community X" or "a chat with Y".
    headline: String,
    invite: Invite,
}

pub(super) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub(super) fn html(status: StatusCode, title: &str, body: &str) -> Response {
    let page = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title} - Harmony</title><style>\
         :root{{color-scheme:light dark}}\
         body{{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:12vh auto;padding:0 1rem}}\
         h1{{font-size:1.5rem}}button{{font:inherit;padding:.6rem 1.2rem;border-radius:.5rem;\
         border:0;background:#5b6ee1;color:#fff;cursor:pointer}}\
         a.button{{display:inline-block;margin:0 .5rem .5rem 0;padding:.6rem 1.2rem;\
         border-radius:.5rem;background:#5b6ee1;color:#fff;text-decoration:none}}\
         a.second{{background:none;color:inherit;box-shadow:inset 0 0 0 1px}}\
         code{{word-break:break-all}}.muted{{opacity:.7}}</style></head>\
         <body><h1>{title}</h1>{body}</body></html>",
        title = escape(title),
    );
    let mut response = (
        status,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        page,
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

fn gone() -> Response {
    html(
        StatusCode::GONE,
        "This invite does not work",
        "<p>The invite link is expired, used up or revoked. Ask the person who sent it for a new one.</p>",
    )
}

/// The invite, if it still works.
async fn find(state: &AppState, code: &str) -> Result<Option<Subject>, Response> {
    let internal = || {
        html(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Something went wrong",
            "<p>Please try again in a moment.</p>",
        )
    };
    let row: Option<InviteRow> = sqlx::query_as(
        "SELECT kind, community_id, inviter, expires_at, max_uses, uses \
             FROM chat_invites WHERE code = $1",
    )
    .bind(code)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| internal())?;
    let Some((kind, community_id, inviter, expires_at, max_uses, uses)) = row else {
        return Ok(None);
    };
    if expires_at.is_some_and(|e| e <= now_ms()) || max_uses.is_some_and(|m| uses >= m) {
        return Ok(None);
    }
    let headline = if kind == "dm" {
        let name: Option<Option<String>> =
            // The chat name, else the account's name (a personal invite's inviter is local).
            sqlx::query_scalar(
                "SELECT COALESCE( \
                   (SELECT display_name FROM chat_profiles WHERE fid = $1), \
                   (SELECT display_name FROM actors \
                     WHERE localpart = lower(split_part($1, '@', 1)) AND deleted_at IS NULL))",
            )
                .bind(&inviter)
                .fetch_optional(&state.pool)
                .await
                .map_err(|_| internal())?;
        let who = name.flatten().unwrap_or_else(|| inviter.clone());
        format!("{who} invites you to chat")
    } else {
        let name: Option<String> = sqlx::query_scalar(
            "SELECT name FROM chat_communities WHERE id = $1 AND closed_at IS NULL",
        )
        .bind(community_id.as_deref().unwrap_or_default())
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| internal())?;
        let Some(name) = name else {
            return Ok(None);
        };
        format!("You are invited to {name}")
    };
    Ok(Some(Subject {
        headline,
        invite: Invite {
            kind,
            community_id,
            inviter,
            expires_at,
            max_uses,
            uses,
        },
    }))
}

fn signup_allowed(state: &AppState) -> bool {
    state.config.chat.allow_invite_signups && state.signup.is_some()
}

/// `GET /invite/<code>/signup`, and `GET /invite/<code>` without the web client.
pub async fn page(State(state): State<AppState>, Path(code): Path<String>) -> Response {
    let subject = match find(&state, &code).await {
        Ok(Some(subject)) => subject,
        Ok(None) => return gone(),
        Err(response) => return response,
    };
    let link = format!(
        "{}/invite/{}",
        state.config.public_url.trim_end_matches('/'),
        escape(&code)
    );
    let mut body = format!(
        "<p>This is a Harmony invite. If you already have an account, open the Harmony app, \
         choose <b>Join with an invite</b> and paste this link:</p><p><code>{link}</code></p>"
    );
    if signup_allowed(&state) {
        let _ = write!(
            body,
            "<p>No account yet? You can create one on this server. You choose a name and \
             register a passkey, then you come back to the app, sign in, and the invite is \
             waiting for you.</p>\
             <form method=\"post\" action=\"/invite/{}/signup\">\
             <button type=\"submit\">Create an account</button></form>",
            escape(&code)
        );
    }
    let _ = (
        &subject.invite.kind,
        &subject.invite.inviter,
        subject.invite.expires_at,
    );
    html(StatusCode::OK, &subject.headline, &body)
}

/// The address a request is counted under.
struct Client {
    /// An IPv4 address, or the /64 of an IPv6 one: a whole network is one customer's.
    key: String,
    /// The /48 of an IPv6 address: one site's, which may hold many such networks.
    site: Option<String>,
    /// Loopback or private: it may stand for everyone behind a proxy or a gateway.
    private: bool,
}

/// An address no client on the Internet has: that of a proxy or a gateway near the server.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        // 100.64.0.0/10 is shared space: VPNs such as Tailscale, and provider NAT.
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || matches!(v4.octets(), [100, 64..=127, ..])
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// A forwarded entry as an address; some proxies add a port or brackets.
fn parse_address(entry: &str) -> Option<IpAddr> {
    entry
        .parse()
        .ok()
        .or_else(|| entry.parse::<SocketAddr>().ok().map(|a| a.ip()))
        .or_else(|| entry.strip_prefix('[')?.strip_suffix(']')?.parse().ok())
}

/// The caller's address: the peer, or, when the peer is private (a proxy), the entry of
/// `X-Forwarded-For` that the outermost of the `hops` trusted proxies appended.
fn client(hops: usize, headers: &HeaderMap, extensions: &Extensions) -> Client {
    let peer = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip().to_canonical());
    let forwarded = (hops > 0 && peer.is_none_or(is_private))
        .then(|| {
            headers
                .get_all("x-forwarded-for")
                .iter()
                .rev()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(',').rev())
                .nth(hops - 1)
                .map(str::trim)
                .filter(|v| !v.is_empty() && v.len() < 64)
        })
        .flatten();
    let ip = match forwarded {
        Some(entry) => match parse_address(entry) {
            Some(ip) => Some(ip.to_canonical()),
            None => {
                return Client {
                    key: entry.to_owned(),
                    site: None,
                    private: false,
                };
            }
        },
        None => peer,
    };
    let key = match ip {
        Some(IpAddr::V6(v6)) => {
            let [a, b, c, d, ..] = v6.segments();
            format!("{}/64", Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        Some(ip) => ip.to_string(),
        None => "unknown".to_owned(),
    };
    let site = match ip {
        Some(IpAddr::V6(v6)) => {
            let [a, b, c, ..] = v6.segments();
            Some(format!("{}/48", Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 0)))
        }
        _ => None,
    };
    Client {
        key,
        site,
        private: ip.is_some_and(is_private),
    }
}

/// The key to limit a caller's address by.
pub(super) fn client_ip(state: &AppState, headers: &HeaderMap, extensions: &Extensions) -> String {
    client_key(state.config.trusted_proxy_hops, headers, extensions)
}

/// [`client_ip`], and the key of the site around it, where the address has one (IPv6).
pub(super) fn client_and_site(
    state: &AppState,
    headers: &HeaderMap,
    extensions: &Extensions,
) -> (String, Option<String>) {
    let client = client(state.config.trusted_proxy_hops, headers, extensions);
    (client.key, client.site)
}

/// [`client_ip`] behind `hops` proxies, for callers without the server's state.
fn client_key(hops: usize, headers: &HeaderMap, extensions: &Extensions) -> String {
    client(hops, headers, extensions).key
}

/// [`client_key`], and whether the address is private.
pub(crate) fn client_key_private(
    hops: usize,
    headers: &HeaderMap,
    extensions: &Extensions,
) -> (String, bool) {
    let client = client(hops, headers, extensions);
    (client.key, client.private)
}

/// Sign-ins and key trials one address may start in [`START_WINDOW`]. Each stores a row, and
/// anyone may ask.
const MAX_STARTS: usize = 60;
/// The same for a private address, which may stand for every user of the server.
const MAX_PRIVATE_STARTS: usize = 20 * MAX_STARTS;
/// The networks of one site together may start this many times what one of them may.
pub(super) const SITE_FACTOR: usize = 10;
const START_WINDOW: std::time::Duration = std::time::Duration::from_secs(300);

/// Counts a start of `what` against the caller's address.
pub(super) fn limit_starts(
    state: &AppState,
    what: &str,
    headers: &HeaderMap,
    extensions: &Extensions,
) -> Result<(), ApiError> {
    let client = client(state.config.trusted_proxy_hops, headers, extensions);
    let key = format!("{what}:{}", client.key);
    let max = if client.private {
        // More than one address would send: say once that they are not told apart.
        if state
            .start_limits
            .check(&format!("shared:{key}"), MAX_STARTS, START_WINDOW)
            .is_err()
            && !state.warned_shared_address.swap(true, Ordering::Relaxed)
        {
            tracing::warn!(
                address = %client.key,
                "many {what} come from one private address; if it is a proxy's or a \
                 gateway's, set HARMONY_TRUSTED_PROXY_HOPS or have it send X-Forwarded-For"
            );
        }
        MAX_PRIVATE_STARTS
    } else {
        MAX_STARTS
    };
    // The network first: what it is refused must not count against its neighbours in the site.
    state
        .start_limits
        .check(&key, max, START_WINDOW)
        .and_then(|()| match &client.site {
            Some(site) => {
                state
                    .start_limits
                    .check(&format!("{what}:{site}"), SITE_FACTOR * max, START_WINDOW)
            }
            None => Ok(()),
        })
        .map_err(|_| {
            ApiError::new(ErrorCode::RateLimited)
                .detail(format!("too many {what}; wait a few minutes"))
        })
}

/// `POST /invite/<code>/signup`: makes a signup token and sends the browser to the provider.
pub async fn signup(
    State(state): State<AppState>,
    Path(code): Path<String>,
    request: Request,
) -> Response {
    if !state.config.chat.allow_invite_signups {
        return html(
            StatusCode::FORBIDDEN,
            "Signup is closed",
            "<p>This server does not create accounts from invite links. Ask its administrator.</p>",
        );
    }
    let Some(issuer) = state.signup.clone() else {
        return html(
            StatusCode::FORBIDDEN,
            "Signup is closed",
            "<p>This server has no sign-up service.</p>",
        );
    };
    let subject = match find(&state, &code).await {
        Ok(Some(subject)) => subject,
        Ok(None) => return gone(),
        Err(response) => return response,
    };
    let now = now_ms();
    // Tokens that were made and have not expired hold a place of the invite.
    if let Some(max) = subject.invite.max_uses {
        let pending: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM invite_signups WHERE code = $1 AND expires_at > $2",
        )
        .bind(&code)
        .bind(now)
        .fetch_one(&state.pool)
        .await
        .unwrap_or(i64::MAX);
        if i64::from(subject.invite.uses).saturating_add(pending) >= i64::from(max) {
            return gone();
        }
    }
    let limited = || {
        let mut response = html(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many tries",
            "<p>Please wait a while and try again.</p>",
        );
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("3600"));
        response
    };
    let ip = client_ip(&state, request.headers(), request.extensions());
    if state
        .signup_limits
        .check(&format!("signup-ip:{ip}"), PER_IP_PER_HOUR, HOUR)
        .is_err()
        || state
            .signup_limits
            .check(&format!("signup-invite:{code}"), PER_INVITE_PER_HOUR, HOUR)
            .is_err()
    {
        return limited();
    }
    let Ok(made) = issuer.issue(TOKEN_TTL).await else {
        return html(
            StatusCode::BAD_GATEWAY,
            "Signup is not available right now",
            "<p>The sign-up service did not answer. Please try again in a moment.</p>",
        );
    };
    let expires_at = now + i64::try_from(TOKEN_TTL.as_millis()).unwrap_or(i64::MAX);
    if sqlx::query(
        "INSERT INTO invite_signups (code, token_id, created_at, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(&code)
    .bind(&made.id)
    .bind(now)
    .bind(expires_at)
    .execute(&state.pool)
    .await
    .is_err()
    {
        return html(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Something went wrong",
            "<p>Please try again in a moment.</p>",
        );
    }
    tracing::info!(community = ?subject.invite.community_id, kind = %subject.invite.kind, "signup token made for an invite");
    let mut response = Redirect::to(&made.url).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proxy_in_shared_or_link_local_space_is_believed() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.7".parse().unwrap());
        let from = |peer: &str| {
            let mut extensions = Extensions::new();
            let peer = SocketAddr::new(peer.parse().unwrap(), 4000);
            extensions.insert(ConnectInfo(peer));
            client(1, &headers, &extensions).key
        };
        for peer in [
            "100.64.0.1",
            "100.127.255.254",
            "::ffff:100.100.1.1",
            "fe80::1",
        ] {
            assert_eq!(from(peer), "203.0.113.7", "{peer}");
        }
        for peer in ["100.63.255.255", "100.128.0.1"] {
            assert_eq!(from(peer), peer);
        }
    }
}
