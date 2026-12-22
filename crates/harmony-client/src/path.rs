// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Request paths made from IDs. An ID that a server or another user named is one path
//! segment, whatever it contains: `\`, `..`, `?` or `#` must not turn a request into another.

use std::fmt::{Display, Write};

/// `format!` for a request path: every argument is encoded with [`seg`]. All arguments are
/// given after the literal (`{}`), so that none goes into the path as it is.
macro_rules! api_path {
    ($path:literal $(, $arg:expr)* $(,)?) => {
        format!($path $(, $crate::path::seg(&$arg))*)
    };
}

/// `value` as one segment of a path (or one value of a query).
pub(crate) fn seg(value: &(impl Display + ?Sized)) -> String {
    let value = value.to_string();
    // A segment of dots only would still be resolved, encoded or not (`%2e` is a dot to the
    // URL parser), so its dots are encoded twice: the server finds nothing of that name.
    if !value.is_empty() && value.bytes().all(|b| b == b'.') {
        return "%252E".repeat(value.len());
    }
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        // `@` and `:` mean nothing in a segment: FIDs and `@me` stay as they are.
        if byte.is_ascii_alphanumeric() || b"-._~@:".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Whether `id` has the form of an ID that names something (ULID, base64url): one that does
/// not is not kept.
pub(crate) fn plain_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Whether the URL parser takes `path` behind `base` as it is written: a second look for a
/// path that was not made with [`seg`].
pub(crate) fn unchanged(base: &str, path: &str) -> bool {
    reqwest::Url::parse(&format!("{base}{path}"))
        .is_ok_and(|url| url.fragment().is_none() && url.as_str().ends_with(path))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    const HOSTILE: [&str; 9] = [
        r"\..\..\..\communities\01J",
        "../../communities/01J",
        "%2e%2e",
        "%2E%2E/x",
        "..",
        ".",
        "01J?limit=1",
        "01J#frag",
        "",
    ];

    /// The path the server is asked for, as the URL parser of the HTTP client makes it.
    fn requested(path: &str) -> String {
        let url = reqwest::Url::parse(&format!("http://home.test/base{path}")).unwrap();
        assert_eq!(url.fragment(), None, "{path}");
        assert_eq!(url.query(), None, "{path}");
        url.path().to_owned()
    }

    #[test]
    fn a_hostile_id_stays_one_segment() {
        for id in HOSTILE {
            for path in [
                api_path!("/me/spaces/{}", format!("evil.test/{id}")),
                api_path!("/channels/{}/messages/{}", id, id),
                api_path!("/attachments/{}/content", id),
                api_path!("/mls/groups/{}/commits", id),
            ] {
                let got = requested(&path);
                assert_eq!(got, format!("/base{path}"), "{id}");
                assert_eq!(
                    got.matches('/').count(),
                    path.matches('/').count() + 1,
                    "{id}"
                );
            }
        }
    }

    #[test]
    fn ordinary_ids_are_not_changed() {
        for id in [
            "01JD8N7Q4M0V6Z3K9T2B5C8F1A",
            "alice@a.test:8443",
            "a-b_c.d~",
            "@me",
        ] {
            assert_eq!(seg(id), id);
        }
        assert_eq!(seg("a b/c?d"), "a%20b%2Fc%3Fd");
    }

    #[test]
    fn a_path_the_url_parser_would_change_is_refused() {
        let base = "http://home.test/base";
        for path in [
            r"/me/spaces/a\..\..\communities",
            "/channels/../communities/x",
            "/channels/%2e%2e/x",
            "/channels/x#y",
        ] {
            assert!(!unchanged(base, path), "{path}");
        }
        assert!(unchanged(base, "/me/spaces/a.test:1%2Fx?limit=1&after=@me"));
    }

    /// A new call that puts a value into a path as it is fails here.
    #[test]
    fn no_path_is_made_with_a_bare_value() {
        fn files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    files(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let mut all = Vec::new();
        files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut all);
        let mut bare = Vec::new();
        for file in all.iter().filter(|f| !f.ends_with("path.rs")) {
            let text = std::fs::read_to_string(file).unwrap();
            for (at, _) in text.match_indices("format!(") {
                let rest = text[at + 8..].trim_start();
                let Some(literal) = rest.strip_prefix('"').and_then(|r| r.split('"').next()) else {
                    continue;
                };
                // A path of the API, alone or behind a base URL.
                let is_path = (literal.starts_with('/') && literal[1..].contains('/'))
                    || literal.starts_with("{base}{")
                    || literal.starts_with("/{");
                let value_in_path = literal.match_indices('{').any(|(i, _)| {
                    let before = &literal[..i];
                    let name = literal[i + 1..].split('}').next().unwrap_or("");
                    let constant = !name.is_empty()
                        && name.chars().all(|c| c.is_ascii_uppercase() || c == '_');
                    (before.ends_with('/') || before.ends_with('=')) && !constant
                });
                // A value behind a base URL goes through `seg` as an argument.
                let encoded = literal.starts_with('{') && rest[literal.len()..].contains("seg(");
                if is_path && value_in_path && !encoded {
                    bare.push(format!("{}: {literal}", file.display()));
                }
            }
        }
        // Not a request path: the text of a slash command.
        bare.retain(|b| !b.ends_with("integrations.rs: /{}"));
        assert!(bare.is_empty(), "{}", bare.join("\n"));
    }
}
