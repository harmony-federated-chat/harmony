// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

#[cfg(target_arch = "wasm32")]
pub mod account;
#[cfg(target_arch = "wasm32")]
pub mod chat;
pub mod chat_json;
pub mod events;
pub mod keystore;
pub mod localstore;
pub mod logger;
#[cfg(target_arch = "wasm32")]
pub mod prf;
#[cfg(target_arch = "wasm32")]
pub mod web;
#[cfg(target_arch = "wasm32")]
pub mod webstore;

/// The crate version, as set in `Cargo.toml`.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Parses message text (chat spec §2.9.6) and returns the AST as JSON, in the form of the spec's
/// test vectors (`docs/spec/markdown-vectors.json`).
#[must_use]
pub fn markdown_to_json(text: &str) -> String {
    harmony_markdown::parse(text).to_json()
}

/// The text of a message without formatting, for previews. Mentions show as `@fid`.
#[must_use]
pub fn markdown_to_plain_text(text: &str) -> String {
    harmony_markdown::parse(text).to_plain_text()
}

/// Like [`markdown_to_plain_text`], with the display names of mentioned people (`name_of` gets
/// the fid).
#[must_use]
pub fn markdown_to_plain_text_with(text: &str, name_of: &dyn Fn(&str) -> Option<String>) -> String {
    harmony_markdown::parse(text).to_plain_text_with(name_of)
}

/// The JavaScript names of the functions above (`parseMarkdown`, `markdownPlainText`).
#[cfg(target_arch = "wasm32")]
mod js {
    use wasm_bindgen::prelude::wasm_bindgen;

    #[wasm_bindgen(js_name = parseMarkdown)]
    #[must_use]
    pub fn parse_markdown(text: &str) -> String {
        super::markdown_to_json(text)
    }

    #[wasm_bindgen(js_name = markdownPlainText)]
    #[must_use]
    pub fn markdown_plain_text(text: &str, names: wasm_bindgen::JsValue) -> String {
        // `names`: an optional object of display names by fid.
        if !names.is_object() {
            return super::markdown_to_plain_text(text);
        }
        super::markdown_to_plain_text_with(text, &|fid| {
            js_sys::Reflect::get(&names, &fid.into())
                .ok()
                .and_then(|v| v.as_string())
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_matches_package() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn markdown_is_exposed_as_json_and_plain_text() {
        assert_eq!(
            super::markdown_to_json("**a**"),
            r#"[{"t":"paragraph","c":[{"t":"strong","c":[{"t":"text","v":"a"}]}]}]"#
        );
        assert_eq!(super::markdown_to_plain_text("**a** ||b||"), "a ▮▮▮");
    }

    #[test]
    fn plain_text_can_name_the_mentioned_people() {
        let name = |f: &str| (f == "u-ada").then(|| "Ada".to_owned());
        assert_eq!(
            super::markdown_to_plain_text_with("hi <@u-ada> <@u-x>", &name),
            "hi @Ada @u-x"
        );
    }
}
