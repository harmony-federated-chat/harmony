// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Content rules of auto-moderation (spec §2.15b): keyword and regular-expression rules that
//! clients enforce, because the host cannot read message text. This module is pure: it
//! validates, compiles and matches rules; storing them encrypted is [`super::ChatClient`]'s job.
//!
//! Matching is linear time: the `regex` crate has no backreferences or look-around, and every
//! pattern is compiled with a size limit, so a hostile rule cannot hang a client.

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

/// Most rules in one document (spec §2.15b).
pub const MAX_RULES: usize = 50;
/// Most patterns in one rule.
pub const MAX_PATTERNS: usize = 100;
/// Longest pattern, in characters.
pub const MAX_PATTERN_CHARS: usize = 200;
/// Compiled size limit of one pattern, in bytes.
const SIZE_LIMIT: usize = 256 * 1024;

/// How a rule's patterns are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    /// Whole words; a trailing `*` matches any word that starts with the pattern.
    Keyword,
    /// A regular expression (linear-time syntax, no look-around or backreferences).
    Regex,
}

/// What a match does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    /// The sender's client refuses to send; a moderator's client hides the message.
    Block,
    /// A moderator's client marks the message and files a report.
    Flag,
    /// A moderator's client also times the author out.
    Timeout,
}

/// One rule.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ContentRule {
    /// ID (a ULID, set by the editor).
    pub id: String,
    /// Shown to senders and moderators.
    pub name: String,
    /// How `patterns` are read.
    pub kind: RuleKind,
    /// The patterns; a message matches if any of them does.
    pub patterns: Vec<String>,
    /// Whether case matters.
    #[serde(default)]
    pub case_sensitive: bool,
    /// What a match does.
    #[serde(default)]
    pub actions: Vec<RuleAction>,
    /// Length of the timeout, for [`RuleAction::Timeout`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
    /// Members with one of these roles are not checked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exempt_roles: Vec<String>,
}

impl ContentRule {
    /// Whether a match makes the sender's client refuse the message.
    #[must_use]
    pub fn blocks(&self) -> bool {
        self.actions.contains(&RuleAction::Block)
    }

    /// Whether a match files a report.
    #[must_use]
    pub fn flags(&self) -> bool {
        self.actions.iter().any(|a| {
            matches!(
                a,
                RuleAction::Flag | RuleAction::Timeout | RuleAction::Block
            )
        })
    }
}

/// The document stored encrypted in each channel.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ContentRules {
    /// Always 1.
    #[serde(default = "one")]
    pub version: u32,
    /// The rules.
    #[serde(default)]
    pub rules: Vec<ContentRule>,
}

const fn one() -> u32 {
    1
}

impl Default for ContentRules {
    fn default() -> Self {
        Self {
            version: 1,
            rules: Vec::new(),
        }
    }
}

/// The regular expression of one pattern.
fn build(rule: &ContentRule, pattern: &str) -> Result<Regex, String> {
    let source = match rule.kind {
        RuleKind::Regex => pattern.to_owned(),
        RuleKind::Keyword => {
            let (word, prefix) = pattern
                .strip_suffix('*')
                .map_or((pattern, false), |w| (w, true));
            let word = regex::escape(word.trim());
            // `regex` has no look-behind: the boundary is a character that is not part of a word.
            let boundary = r"[^\p{L}\p{N}_]";
            if prefix {
                format!("(?:^|{boundary}){word}")
            } else {
                format!("(?:^|{boundary}){word}(?:$|{boundary})")
            }
        }
    };
    RegexBuilder::new(&source)
        .case_insensitive(!rule.case_sensitive)
        .size_limit(SIZE_LIMIT)
        .dfa_size_limit(SIZE_LIMIT * 4)
        .nest_limit(50)
        .build()
        .map_err(|e| e.to_string())
}

impl ContentRules {
    /// Checks the limits of spec §2.15b and that every pattern compiles.
    ///
    /// # Errors
    ///
    /// A message naming the first problem, for the editor to show.
    pub fn validate(&self) -> Result<(), String> {
        if self.rules.len() > MAX_RULES {
            return Err(format!("at most {MAX_RULES} rules"));
        }
        for rule in &self.rules {
            if rule.name.trim().is_empty() {
                return Err("every rule needs a name".to_owned());
            }
            if rule.patterns.is_empty() || rule.patterns.len() > MAX_PATTERNS {
                return Err(format!(
                    "{}: 1 to {MAX_PATTERNS} patterns are allowed",
                    rule.name
                ));
            }
            for p in &rule.patterns {
                if p.trim().is_empty() || p.chars().count() > MAX_PATTERN_CHARS {
                    return Err(format!(
                        "{}: patterns are 1 to {MAX_PATTERN_CHARS} characters",
                        rule.name
                    ));
                }
                build(rule, p).map_err(|e| format!("{}: {p}: {e}", rule.name))?;
            }
        }
        Ok(())
    }

    /// Compiles the rules. A pattern that does not compile is left out and listed in
    /// [`CompiledRules::errors`]; it never stops the others.
    #[must_use]
    pub fn compile(&self) -> CompiledRules {
        let mut compiled = Vec::new();
        let mut errors = Vec::new();
        for rule in self.rules.iter().take(MAX_RULES) {
            let mut res = Vec::new();
            for p in rule.patterns.iter().take(MAX_PATTERNS) {
                if p.chars().count() > MAX_PATTERN_CHARS {
                    errors.push((rule.id.clone(), format!("{p}: too long")));
                    continue;
                }
                match build(rule, p) {
                    Ok(r) => res.push(r),
                    Err(e) => errors.push((rule.id.clone(), format!("{p}: {e}"))),
                }
            }
            compiled.push((rule.clone(), res));
        }
        CompiledRules {
            rules: compiled,
            errors,
        }
    }
}

/// Rules ready to match.
#[derive(Debug, Clone, Default)]
pub struct CompiledRules {
    rules: Vec<(ContentRule, Vec<Regex>)>,
    errors: Vec<(String, String)>,
}

impl CompiledRules {
    /// Whether there is nothing to check.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The patterns that did not compile, as `(rule id, reason)`.
    #[must_use]
    pub fn errors(&self) -> &[(String, String)] {
        &self.errors
    }

    /// Every rule `text` matches, for an author with `roles` (exempt roles skip a rule).
    #[must_use]
    pub fn matches(&self, text: &str, roles: &[String]) -> Vec<&ContentRule> {
        self.rules
            .iter()
            .filter(|(rule, _)| !rule.exempt_roles.iter().any(|r| roles.contains(r)))
            .filter(|(_, res)| res.iter().any(|r| r.is_match(text)))
            .map(|(rule, _)| rule)
            .collect()
    }

    /// The first rule `text` matches.
    #[must_use]
    pub fn first_match(&self, text: &str, roles: &[String]) -> Option<&ContentRule> {
        self.matches(text, roles).into_iter().next()
    }

    /// The first matching rule that blocks sending: the sender's courtesy check.
    #[must_use]
    pub fn blocking_match(&self, text: &str, roles: &[String]) -> Option<&ContentRule> {
        self.matches(text, roles).into_iter().find(|r| r.blocks())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(kind: RuleKind, patterns: &[&str], actions: &[RuleAction]) -> ContentRule {
        ContentRule {
            id: "r1".into(),
            name: "No bad words".into(),
            kind,
            patterns: patterns.iter().map(|p| (*p).to_owned()).collect(),
            case_sensitive: false,
            actions: actions.to_vec(),
            timeout_seconds: None,
            exempt_roles: Vec::new(),
        }
    }

    fn rules(rule: ContentRule) -> CompiledRules {
        ContentRules {
            version: 1,
            rules: vec![rule],
        }
        .compile()
    }

    #[test]
    fn keywords_match_whole_words_only_and_ignore_case() {
        let c = rules(rule(
            RuleKind::Keyword,
            &["bad", "worse word"],
            &[RuleAction::Block],
        ));
        for hit in [
            "bad",
            "Bad.",
            "this is BAD!",
            "a worse word here",
            "(bad)",
            "x,bad",
        ] {
            assert!(c.first_match(hit, &[]).is_some(), "{hit}");
        }
        for miss in ["badge", "abad", "bad_word", "worse words", "ba d", ""] {
            assert!(c.first_match(miss, &[]).is_none(), "{miss}");
        }
    }

    #[test]
    fn a_trailing_star_matches_a_word_prefix() {
        let c = rules(rule(RuleKind::Keyword, &["spam*"], &[RuleAction::Flag]));
        assert!(c.first_match("spammer here", &[]).is_some());
        assert!(c.first_match("SPAM", &[]).is_some());
        assert!(c.first_match("antispam", &[]).is_none());
    }

    #[test]
    fn keywords_are_literal_not_patterns() {
        let c = rules(rule(
            RuleKind::Keyword,
            &["a.b", "c+"],
            &[RuleAction::Block],
        ));
        assert!(c.first_match("see a.b now", &[]).is_some());
        assert!(c.first_match("see axb now", &[]).is_none());
        assert!(c.first_match("c+", &[]).is_some());
    }

    #[test]
    fn unicode_words_and_case_sensitivity() {
        let mut r = rule(RuleKind::Keyword, &["Größe"], &[RuleAction::Block]);
        assert!(rules(r.clone()).first_match("die GRÖSSE?", &[]).is_none());
        assert!(rules(r.clone()).first_match("die größe", &[]).is_some());
        r.case_sensitive = true;
        assert!(rules(r.clone()).first_match("die größe", &[]).is_none());
        assert!(rules(r).first_match("die Größe", &[]).is_some());
    }

    #[test]
    fn regexes_match_anywhere_and_exemptions_apply() {
        let mut r = rule(RuleKind::Regex, &[r"\b\d{3}-\d{4}\b"], &[RuleAction::Block]);
        r.exempt_roles = vec!["mods".into()];
        let c = rules(r);
        assert!(c.first_match("call 555-1234 now", &[]).is_some());
        assert!(c.first_match("call 5555-12345", &[]).is_none());
        assert!(c.first_match("call 555-1234", &["mods".into()]).is_none());
        assert!(c.blocking_match("555-1234", &[]).is_some());
    }

    #[test]
    fn blocking_needs_the_block_action() {
        let c = rules(rule(RuleKind::Keyword, &["x"], &[RuleAction::Flag]));
        assert!(c.first_match("x", &[]).is_some());
        assert!(c.blocking_match("x", &[]).is_none());
    }

    #[test]
    fn bad_patterns_are_reported_and_do_not_stop_the_others() {
        let doc = ContentRules {
            version: 1,
            rules: vec![
                rule(RuleKind::Regex, &["(unclosed"], &[RuleAction::Block]),
                ContentRule {
                    id: "r2".into(),
                    ..rule(RuleKind::Keyword, &["fine"], &[RuleAction::Block])
                },
            ],
        };
        assert!(doc.validate().is_err());
        let c = doc.compile();
        assert_eq!(c.errors().len(), 1);
        assert_eq!(c.errors()[0].0, "r1");
        assert_eq!(
            c.first_match("fine", &[]).map(|r| r.id.as_str()),
            Some("r2")
        );
    }

    #[test]
    fn look_around_and_backreferences_do_not_compile() {
        for p in [r"(?=x)y", r"(a)\1", r"(?<!a)b"] {
            let doc = ContentRules {
                version: 1,
                rules: vec![rule(RuleKind::Regex, &[p], &[RuleAction::Block])],
            };
            assert!(doc.validate().is_err(), "{p}");
        }
    }

    #[test]
    fn hostile_patterns_cannot_blow_up() {
        // Nested counted repetition: huge to compile, so the size limit refuses it.
        let doc = ContentRules {
            version: 1,
            rules: vec![rule(
                RuleKind::Regex,
                &[r"((a{100}){100}){100}"],
                &[RuleAction::Block],
            )],
        };
        assert!(doc.validate().is_err());
        // Classic catastrophic backtracking is linear here.
        let c = rules(rule(RuleKind::Regex, &[r"(a+)+$"], &[RuleAction::Block]));
        let text = format!("{}b", "a".repeat(100_000));
        let start = crate::rt::Instant::now();
        assert!(c.first_match(&text, &[]).is_none());
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn limits_of_the_document_are_enforced() {
        let many = ContentRules {
            version: 1,
            rules: (0..=MAX_RULES)
                .map(|_| rule(RuleKind::Keyword, &["x"], &[]))
                .collect(),
        };
        assert!(many.validate().is_err());
        let long = "x".repeat(MAX_PATTERN_CHARS + 1);
        let doc = ContentRules {
            version: 1,
            rules: vec![rule(RuleKind::Keyword, &[long.as_str()], &[])],
        };
        assert!(doc.validate().is_err());
        let empty = ContentRules {
            version: 1,
            rules: vec![rule(RuleKind::Keyword, &[], &[])],
        };
        assert!(empty.validate().is_err());
        assert!(ContentRules::default().validate().is_ok());
    }

    #[test]
    fn the_document_round_trips_with_defaults() {
        let doc: ContentRules = serde_json::from_str(
            r#"{ "rules": [ { "id": "1", "name": "n", "kind": "regex", "patterns": ["a"],
                 "actions": ["block", "timeout"], "timeout_seconds": 600 } ] }"#,
        )
        .unwrap();
        assert_eq!(doc.version, 1);
        assert!(!doc.rules[0].case_sensitive);
        assert_eq!(
            doc.rules[0].actions,
            [RuleAction::Block, RuleAction::Timeout]
        );
        let back: ContentRules =
            serde_json::from_value(serde_json::to_value(&doc).unwrap()).unwrap();
        assert_eq!(back, doc);
    }
}
