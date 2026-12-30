// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A one-time login code or link of the identity provider, typed or pasted on a new device.
//!
//! Signing in on a new device with it takes two steps: the browser opens the link, which signs it
//! in at the identity provider (no passkey needed), then the normal login runs and finds that
//! session. This module reads what the user typed and builds the link to open.

use crate::address::check_server_url;
use url::Url;

use super::LoginError;

/// What the user typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OneTimeInput {
    /// Only the code. The identity provider's address is found out from the home server.
    Code(String),
    /// A whole link: where it points and the code inside it.
    Link { origin: String, code: String },
}

/// Why the input is no code or link.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OneTimeError {
    #[error("Enter the code or paste the link.")]
    Empty,
    #[error("This is not a sign-in code or link.")]
    NotACode,
    #[error("This link is for another identity provider than the one of this server.")]
    WrongHost,
}

fn is_code(text: &str) -> bool {
    (4..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Reads a bare code or a link of the form `https://host/lc/<code>`. Spaces around it and inside a
/// code (a code shown in groups) are ignored.
///
/// # Errors
///
/// [`OneTimeError`] if it is neither.
pub fn parse_one_time(input: &str) -> Result<OneTimeInput, OneTimeError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(OneTimeError::Empty);
    }
    if input.contains("://") {
        let url = Url::parse(input).map_err(|_| OneTimeError::NotACode)?;
        let code = url
            .path()
            .strip_prefix("/lc/")
            .map(|c| c.trim_end_matches('/'))
            .filter(|c| is_code(c))
            .filter(|_| matches!(url.scheme(), "http" | "https"))
            .ok_or(OneTimeError::NotACode)?;
        return Ok(OneTimeInput::Link {
            origin: url.origin().ascii_serialization(),
            code: code.to_owned(),
        });
    }
    let compact: String = input.split_whitespace().collect();
    if is_code(&compact) {
        Ok(OneTimeInput::Code(compact))
    } else {
        Err(OneTimeError::NotACode)
    }
}

/// The link to open in the browser for `input`, given the identity provider's `idp_origin`.
///
/// # Errors
///
/// [`OneTimeError::WrongHost`] if a pasted link points somewhere else than `idp_origin`.
pub fn link_to_open(input: &OneTimeInput, idp_origin: &str) -> Result<String, OneTimeError> {
    let idp = idp_origin.trim_end_matches('/');
    match input {
        OneTimeInput::Code(code) => Ok(format!("{idp}/lc/{code}")),
        OneTimeInput::Link { origin, code } if origin == idp => Ok(format!("{idp}/lc/{code}")),
        OneTimeInput::Link { .. } => Err(OneTimeError::WrongHost),
    }
}

/// Where the user adds and renames passkeys at the identity provider: the server `server_url`
/// redirects there. It is opened without a login link: making one asks for a passkey, which a
/// user without any cannot give, and after a sign-in the browser is usually still signed in there.
#[must_use]
pub fn passkeys_page(server_url: &str) -> String {
    format!(
        "{}/.p2/core/v1/auth/passkeys",
        server_url.trim_end_matches('/')
    )
}

/// Where `input` signs in: the server `server_url` redirects the code to its identity provider.
/// For web clients, which cannot find the provider and so cannot check a pasted link's host.
#[must_use]
pub fn one_time_page(server_url: &str, input: &OneTimeInput) -> String {
    let (OneTimeInput::Code(code) | OneTimeInput::Link { code, .. }) = input;
    format!(
        "{}/.p2/core/v1/auth/code/{code}",
        server_url.trim_end_matches('/')
    )
}

/// The origin of the identity provider that `server_url` sends logins to: asks the authorize
/// endpoint and looks at where the redirects end.
///
/// # Errors
///
/// Fails if the server is unreachable or does not redirect to an identity provider.
pub async fn idp_origin(http: &reqwest::Client, server_url: &str) -> Result<String, LoginError> {
    let login = super::PendingLogin::new(server_url, "http://127.0.0.1:1/callback", None)?;
    let response = http
        .get(login.authorize_url())
        .timeout(crate::rt::REQUEST_LIMIT)
        .send()
        .await?;
    let url = response.url();
    // The person's browser is sent there.
    check_server_url(url.as_str())?;
    let server = Url::parse(server_url).map_err(|e| LoginError::InvalidUrl(e.to_string()))?;
    if url.origin() == server.origin() {
        return Err(LoginError::Protocol(
            "the server did not send the login to an identity provider".into(),
        ));
    }
    Ok(url.origin().ascii_serialization())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_passkeys_page_is_asked_of_the_server() {
        assert_eq!(
            passkeys_page("https://chat.example.org/"),
            "https://chat.example.org/.p2/core/v1/auth/passkeys"
        );
    }

    /// A web client cannot know the identity provider's host, so a pasted link's is not
    /// checked: only its code is used, at the own provider.
    #[test]
    fn a_code_or_link_is_asked_of_the_server() {
        for typed in ["BBm jB5", "https://elsewhere.example/lc/BBmjB5"] {
            let input = parse_one_time(typed).unwrap();
            assert_eq!(
                one_time_page("https://chat.example.org/", &input),
                "https://chat.example.org/.p2/core/v1/auth/code/BBmjB5"
            );
        }
    }

    #[test]
    fn a_bare_code_is_taken_as_it_is() {
        assert_eq!(
            parse_one_time("BBmjB5"),
            Ok(OneTimeInput::Code("BBmjB5".into()))
        );
    }

    #[test]
    fn spaces_and_line_breaks_are_ignored() {
        assert_eq!(
            parse_one_time("  BBm jB5\n"),
            Ok(OneTimeInput::Code("BBmjB5".into()))
        );
    }

    #[test]
    fn a_link_gives_its_origin_and_code() {
        assert_eq!(
            parse_one_time(" https://id.example.org/lc/BBmjB5 "),
            Ok(OneTimeInput::Link {
                origin: "https://id.example.org".into(),
                code: "BBmjB5".into()
            })
        );
        assert_eq!(
            parse_one_time("http://localhost:1411/lc/BBmjB5/?x=1"),
            Ok(OneTimeInput::Link {
                origin: "http://localhost:1411".into(),
                code: "BBmjB5".into()
            })
        );
    }

    #[test]
    fn other_input_is_refused() {
        assert_eq!(parse_one_time("   "), Err(OneTimeError::Empty));
        assert_eq!(parse_one_time("abc"), Err(OneTimeError::NotACode));
        assert_eq!(parse_one_time("a/b/c/d/e"), Err(OneTimeError::NotACode));
        assert_eq!(
            parse_one_time("https://id.example.org/settings"),
            Err(OneTimeError::NotACode)
        );
        assert_eq!(
            parse_one_time("javascript://x/lc/BBmjB5"),
            Err(OneTimeError::NotACode)
        );
    }

    #[test]
    fn the_link_to_open_uses_the_identity_provider_of_the_server() {
        let code = OneTimeInput::Code("BBmjB5".into());
        assert_eq!(
            link_to_open(&code, "https://id.example.org/").as_deref(),
            Ok("https://id.example.org/lc/BBmjB5")
        );
        let link = parse_one_time("https://id.example.org/lc/BBmjB5").unwrap();
        assert_eq!(
            link_to_open(&link, "https://id.example.org").as_deref(),
            Ok("https://id.example.org/lc/BBmjB5")
        );
    }

    #[test]
    fn a_link_for_another_host_is_refused() {
        let link = parse_one_time("https://evil.example.net/lc/BBmjB5").unwrap();
        assert_eq!(
            link_to_open(&link, "https://id.example.org"),
            Err(OneTimeError::WrongHost)
        );
    }
}
