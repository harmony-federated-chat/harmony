// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Which server addresses a client accepts. The one place that decides it: every client
//! constructor, and every address learnt from a server, goes through here, so nothing is sent
//! before the check.
//!
//! `https` (and `wss`) always; `http` (and `ws`) only to `localhost` and names under
//! `.localhost`, which stay on this machine. No user name or password in the address.

use url::Url;

/// Why an address is refused. It does not repeat the address, which may hold a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    /// Not a URL of a server.
    #[error("not a server address")]
    Invalid,
    /// Unencrypted, to another machine.
    #[error("this address is not secure, use https://")]
    Insecure,
    /// It holds a user name or a password.
    #[error("a server address must not hold a user name or password")]
    Credentials,
}

/// Whether `host` (of a parsed URL) is this machine by name: `localhost` or a name under
/// `.localhost`. IP addresses are not.
#[must_use]
pub fn is_local_host(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    host == "localhost"
        || host
            .strip_suffix(".localhost")
            .is_some_and(|sub| !sub.is_empty() && !sub.ends_with('.'))
}

/// The server address `url`, if a client may send to it.
///
/// # Errors
///
/// [`AddressError`] if not.
pub fn check_server_url(url: &str) -> Result<Url, AddressError> {
    check(url, "https", "http")
}

/// The form of the server address `url` to keep and to build addresses from: as it was checked
/// (scheme and host in lower case), without a trailing slash.
///
/// # Errors
///
/// [`AddressError`] if it is refused.
pub fn server_address(url: &str) -> Result<String, AddressError> {
    Ok(check_server_url(url)?
        .as_str()
        .trim_end_matches('/')
        .to_owned())
}

/// As [`check_server_url`], for a gateway (`wss://` or `ws://`).
///
/// # Errors
///
/// [`AddressError`] if it is refused.
pub fn check_gateway_url(url: &str) -> Result<Url, AddressError> {
    check(url, "wss", "ws")
}

fn check(url: &str, secure: &str, plain: &str) -> Result<Url, AddressError> {
    let url = Url::parse(url).map_err(|_| AddressError::Invalid)?;
    if url.scheme() != secure && url.scheme() != plain {
        return Err(AddressError::Invalid);
    }
    let Some(host) = url.host_str() else {
        return Err(AddressError::Invalid);
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AddressError::Credentials);
    }
    if url.scheme() == plain && !is_local_host(host) {
        return Err(AddressError::Insecure);
    }
    Ok(url)
}

/// Why `error` is a refused redirect, if it is one.
pub(crate) fn refused_redirect(error: &reqwest::Error) -> Option<AddressError> {
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        if let Some(refused) = cause.downcast_ref::<AddressError>() {
            return Some(*refused);
        }
        source = cause.source();
    }
    None
}

/// Redirects are followed only to addresses that [`check_server_url`] accepts, so an
/// `https` server cannot send a request, with its token, on over plain text. The browser's
/// `fetch` follows redirects itself.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        // reqwest's own limit, which a custom policy replaces.
        if attempt.previous().len() > 10 {
            return attempt.error("too many redirects");
        }
        match check_server_url(attempt.url().as_str()) {
            Ok(_) => attempt.follow(),
            Err(refused) => attempt.error(refused),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_addresses_and_this_machine_by_name_are_accepted() {
        for url in [
            "https://chat.example.org",
            "https://127.0.0.1:8443",
            "https://[::1]",
            "http://localhost:8080/",
            "HTTP://LocalHost",
            "http://localhost.",
            "http://a.localhost:1",
            "http://A.B.LOCALHOST./x",
        ] {
            assert!(check_server_url(url).is_ok(), "{url}");
        }
        for url in [
            "wss://chat.example.org",
            "ws://localhost:1",
            "ws://a.localhost",
        ] {
            assert!(check_gateway_url(url).is_ok(), "{url}");
        }
    }

    #[test]
    fn plain_text_to_anything_else_is_refused() {
        for url in [
            "http://chat.example.org",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://192.168.1.10",
            "http://2130706433",
            "http://evil-localhost.com",
            "http://localhost.example.org",
            "http://localhost..",
            "http://notlocalhost",
        ] {
            assert_eq!(check_server_url(url), Err(AddressError::Insecure), "{url}");
        }
        assert_eq!(
            check_gateway_url("ws://127.0.0.1"),
            Err(AddressError::Insecure)
        );
    }

    #[test]
    fn a_user_name_or_password_is_refused() {
        for url in [
            "http://localhost@evil.example",
            "https://user@chat.example.org",
            "https://:secret@chat.example.org",
            "http://user:secret@localhost",
        ] {
            assert_eq!(
                check_server_url(url),
                Err(AddressError::Credentials),
                "{url}"
            );
        }
    }

    #[test]
    fn what_is_no_server_address_is_refused() {
        for url in [
            "",
            "chat.example.org",
            "ftp://localhost",
            "ws://localhost",
            "file:///x",
        ] {
            assert_eq!(check_server_url(url), Err(AddressError::Invalid), "{url}");
        }
        assert_eq!(
            check_gateway_url("https://localhost"),
            Err(AddressError::Invalid)
        );
    }
}
