// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Syntax colouring of code blocks for the web client, like the desktop's `highlight_runs`
//! (`mdview.rs`): two-face's syntaxes found by token, the `base16-eighties.dark` theme, the text
//! split into lines with a plain `\n` run between them.

use std::sync::LazyLock;

use serde::Serialize;
use syntect::easy::HighlightLines;
use syntect::highlighting::{FontStyle, ThemeSet};
use syntect::parsing::SyntaxSet;

static SYNTAXES: LazyLock<SyntaxSet> = LazyLock::new(two_face::syntax::extra_no_newlines);
static THEMES: LazyLock<ThemeSet> = LazyLock::new(ThemeSet::load_defaults);

/// One run of code. Without `c` (a `#rrggbb` colour) the run has the text colour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Span {
    pub t: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub b: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub i: bool,
}

fn plain(t: &str) -> Span {
    Span {
        t: t.to_owned(),
        c: None,
        b: false,
        i: false,
    }
}

/// The runs of `code`, coloured by the syntax of `lang` (plain when it is unknown or missing).
/// Their texts always join to `code`.
#[must_use]
pub fn highlight(lang: &str, code: &str) -> Vec<Span> {
    let Some(syntax) = SYNTAXES.find_syntax_by_token(&lang.to_lowercase()) else {
        return vec![plain(code)];
    };
    let mut hl = HighlightLines::new(syntax, &THEMES.themes["base16-eighties.dark"]);
    let mut out = vec![];
    for (n, line) in code.split('\n').enumerate() {
        if n > 0 {
            out.push(plain("\n"));
        }
        let Ok(runs) = hl.highlight_line(line, &SYNTAXES) else {
            out.push(plain(line));
            continue;
        };
        for (style, text) in runs {
            let c = style.foreground;
            out.push(Span {
                t: text.to_owned(),
                c: Some(format!("#{:02x}{:02x}{:02x}", c.r, c.g, c.b)),
                b: style.font_style.contains(FontStyle::BOLD),
                i: style.font_style.contains(FontStyle::ITALIC),
            });
        }
    }
    out
}

/// The coloured runs of `code` as JSON: `[{"t": text, "c": "#rrggbb", "b": true, "i": true}, ...]`
/// (`c`, `b`, `i` only when set).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen(js_name = highlightCode))]
#[must_use]
pub fn highlight_code(lang: &str, code: &str) -> String {
    serde_json::to_string(&highlight(lang, code)).unwrap_or_else(|_| "[]".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn joined(spans: &[Span]) -> String {
        spans.iter().map(|s| s.t.as_str()).collect()
    }

    #[test]
    fn rust_is_coloured_and_keeps_the_text() {
        let code = "fn main() {}\nlet x = 1;";
        let spans = highlight("Rust", code);
        assert!(spans.iter().any(|s| s.c.is_some()), "no colours");
        assert!(spans.iter().all(|s| {
            s.c.as_deref()
                .is_none_or(|c| c.len() == 7 && c.starts_with('#'))
        }));
        assert_eq!(joined(&spans), code);
    }

    #[test]
    fn unknown_languages_stay_plain() {
        for lang in ["", "nonsense-lang"] {
            let spans = highlight(lang, "a\nb");
            assert_eq!(spans, vec![plain("a\nb")]);
        }
    }

    #[test]
    fn json_has_only_the_set_fields() {
        let json = highlight_code("nonsense-lang", "x");
        assert_eq!(json, r#"[{"t":"x"}]"#);
        let json = highlight_code("rust", "fn");
        assert!(json.contains(r##""c":"#"##), "{json}");
    }
}
