// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

#[cfg(all(target_arch = "wasm32", feature = "app"))]
pub mod account;
#[cfg(all(target_arch = "wasm32", feature = "app"))]
pub mod admin;
#[cfg(all(target_arch = "wasm32", feature = "app"))]
pub mod chat;
pub mod chat_json;
#[cfg(any(all(target_arch = "wasm32", feature = "app"), test))]
mod ended;
pub mod events;
pub mod keystore;
pub mod localstore;
pub mod logger;
#[cfg(all(target_arch = "wasm32", feature = "app"))]
pub mod prf;
#[cfg(all(target_arch = "wasm32", feature = "app"))]
pub mod voice;
pub mod voice_json;
#[cfg(all(target_arch = "wasm32", feature = "app"))]
pub mod web;
#[cfg(all(target_arch = "wasm32", feature = "app"))]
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

/// The content rules (`rules_json`: the `ContentRules` of a channel) that apply to `text` from
/// a sender with `roles`, as the first rule that `pick` takes. A malformed rule set matches nothing.
fn first_rule(
    rules_json: &str,
    text: &str,
    roles: &[String],
    pick: fn(&harmony_client::chat::ContentRule) -> bool,
) -> Option<String> {
    let set: harmony_client::chat::ContentRules = serde_json::from_str(rules_json).ok()?;
    let compiled = set.compile();
    compiled
        .matches(text, roles)
        .into_iter()
        .find(|r| pick(r))
        .map(|r| r.name.clone())
}

/// The name of the first rule that makes the sender's app refuse `text`: the courtesy check
/// before sending (spec §2.14).
#[must_use]
pub fn blocking_rule(rules_json: &str, text: &str, roles: &[String]) -> Option<String> {
    first_rule(
        rules_json,
        text,
        roles,
        harmony_client::chat::ContentRule::blocks,
    )
}

/// The name of the first rule that files a report when a moderator's app reads `text`.
#[must_use]
pub fn flagging_rule(rules_json: &str, text: &str) -> Option<String> {
    first_rule(
        rules_json,
        text,
        &[],
        harmony_client::chat::ContentRule::flags,
    )
}

/// The JavaScript names of the functions above (`parseMarkdown`, `markdownPlainText`,
/// `blockingRule`, `flaggingRule`).
#[cfg(all(target_arch = "wasm32", feature = "app"))]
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

    #[wasm_bindgen(js_name = blockingRule)]
    #[must_use]
    pub fn blocking_rule(rules_json: &str, text: &str, roles: Vec<String>) -> Option<String> {
        super::blocking_rule(rules_json, text, &roles)
    }

    #[wasm_bindgen(js_name = flaggingRule)]
    #[must_use]
    pub fn flagging_rule(rules_json: &str, text: &str) -> Option<String> {
        super::flagging_rule(rules_json, text)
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

    const RULES: &str = r#"{"version":1,"rules":[
        {"id":"a","name":"No ads","kind":"keyword","patterns":["buy now"],"actions":["block"]},
        {"id":"b","name":"Watch","kind":"keyword","patterns":["hmm"],"actions":["flag"],"exempt_roles":["mods"]}]}"#;

    #[test]
    fn a_blocking_rule_names_itself_and_flag_only_rules_do_not_block() {
        let none: Vec<String> = Vec::new();
        assert_eq!(
            super::blocking_rule(RULES, "BUY NOW cheap", &none).as_deref(),
            Some("No ads")
        );
        assert_eq!(super::blocking_rule(RULES, "hmm", &none), None);
        assert_eq!(super::blocking_rule(RULES, "hello", &none), None);
        assert_eq!(super::blocking_rule("not json", "buy now", &none), None);
    }

    #[test]
    fn a_flagging_rule_names_the_first_rule_that_reports() {
        assert_eq!(
            super::flagging_rule(RULES, "hmm ok").as_deref(),
            Some("Watch")
        );
        assert_eq!(
            super::flagging_rule(RULES, "buy now").as_deref(),
            Some("No ads")
        );
        assert_eq!(super::flagging_rule(RULES, "fine"), None);
    }
}
