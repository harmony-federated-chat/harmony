// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Redirect URI rules for public clients. Redirect URIs are compared strictly,
//! never by prefix, and an unacceptable one is never redirected to.
//!
//! Two kinds are accepted:
//! - the web client served by this server: exactly `<public URL>/auth/callback`;
//! - a native app's loopback listener (RFC 8252 §7.3): `http://127.0.0.1:<port>/callback`
//!   or `http://[::1]:<port>/callback`, with an explicit port of 1024 or more.
//!   `localhost` is refused (RFC 8252 §8.3), and so is a query or fragment.

use std::net::IpAddr;

use url::{Host, Url};

/// Path of the web client's login callback page, below the public URL.
pub const WEB_CALLBACK_PATH: &str = "/auth/callback";

/// Path of the native client's loopback listener.
pub const LOOPBACK_CALLBACK_PATH: &str = "/callback";

/// What kind of client a redirect URI belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectKind {
    /// The web client served by this server.
    Web,
    /// A native app listening on the loopback interface.
    Loopback,
}

/// Why a redirect URI was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectError {
    /// Not a URL.
    Invalid,
    /// Has a fragment, a query or credentials.
    Forbidden,
    /// Not the web client URI and not a valid loopback URI.
    NotAllowed,
}

/// Checks `uri` against the rules. `public_url` is the server's public base
/// URL.
///
/// # Errors
///
/// Returns why the URI is refused.
pub fn validate(uri: &str, public_url: &str) -> Result<RedirectKind, RedirectError> {
    let url = Url::parse(uri).map_err(|_| RedirectError::Invalid)?;
    if url.fragment().is_some()
        || url.query().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(RedirectError::Forbidden);
    }
    let web = format!("{}{WEB_CALLBACK_PATH}", public_url.trim_end_matches('/'));
    if uri == web {
        return Ok(RedirectKind::Web);
    }
    let loopback_host = match url.host() {
        Some(Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback() && ip.octets() == [127, 0, 0, 1],
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    let port_ok = url.port().is_some_and(|p| p >= 1024);
    // Comparing the text too keeps odd spellings (`127.1`, `0x7f.1`, default
    // ports, dot segments) out, because `url` normalises them.
    let canonical = url.as_str() == uri;
    if url.scheme() == "http"
        && loopback_host
        && port_ok
        && url.path() == LOOPBACK_CALLBACK_PATH
        && canonical
    {
        Ok(RedirectKind::Loopback)
    } else {
        Err(RedirectError::NotAllowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLIC: &str = "https://chat.example.org";

    #[test]
    fn accepts_the_web_client_callback() {
        assert_eq!(
            validate("https://chat.example.org/auth/callback", PUBLIC),
            Ok(RedirectKind::Web)
        );
        assert_eq!(
            validate(
                "https://chat.example.org/auth/callback",
                "https://chat.example.org/"
            ),
            Ok(RedirectKind::Web)
        );
    }

    #[test]
    fn accepts_loopback_with_a_port() {
        for uri in [
            "http://127.0.0.1:51234/callback",
            "http://[::1]:51234/callback",
            "http://127.0.0.1:1024/callback",
        ] {
            assert_eq!(validate(uri, PUBLIC), Ok(RedirectKind::Loopback), "{uri}");
        }
    }

    #[test]
    fn rejects_everything_else() {
        for uri in [
            "http://localhost:5000/callback",
            "http://127.0.0.1/callback",
            "http://127.0.0.1:80/callback",
            "http://127.0.0.1:1023/callback",
            "http://127.0.0.2:5000/callback",
            "http://127.1:5000/callback",
            "https://127.0.0.1:5000/callback",
            "http://127.0.0.1:5000/other",
            "http://127.0.0.1:5000/callback/",
            "http://127.0.0.1:5000/callback/../callback",
            "http://127.0.0.1:5000",
            "http://0.0.0.0:5000/callback",
            "https://chat.example.org/auth/callback/x",
            "https://chat.example.org/other",
            "https://chat.example.org.evil.test/auth/callback",
            "http://chat.example.org/auth/callback",
            "https://evil.test/auth/callback",
            "myapp://callback",
            "javascript:alert(1)",
        ] {
            assert!(validate(uri, PUBLIC).is_err(), "{uri} must be refused");
        }
    }

    #[test]
    fn rejects_query_fragment_and_credentials() {
        for uri in [
            "http://127.0.0.1:5000/callback?x=1",
            "http://127.0.0.1:5000/callback#frag",
            "https://chat.example.org/auth/callback?next=/",
            "https://user@chat.example.org/auth/callback",
            "http://u:p@127.0.0.1:5000/callback",
        ] {
            assert_eq!(
                validate(uri, PUBLIC),
                Err(RedirectError::Forbidden),
                "{uri}"
            );
        }
        assert_eq!(validate("not a url", PUBLIC), Err(RedirectError::Invalid));
    }
}
