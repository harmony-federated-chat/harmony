// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The Markdown subset of Harmony chat messages: chat spec §2.9.6 (v0.2).
//!
//! [`parse`] is a pure, total function from the message text to a [`Document`]; it never fails
//! and its work and output are bounded by the limits in the spec. [`Document::to_plain_text`]
//! strips the formatting for previews. The AST has a JSON form ([`Document::to_json`]) that the
//! shared test vectors (`docs/spec/markdown-vectors.json`) and the WebAssembly binding use.

mod block;
mod inline;
mod json;
mod plain;

/// A parsed message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Document {
    pub blocks: Vec<Block>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    Paragraph(Vec<Inline>),
    /// `level` is 1 to 3.
    Heading {
        level: u8,
        content: Vec<Inline>,
    },
    Quote(Vec<Block>),
    CodeBlock {
        lang: Option<String>,
        text: String,
    },
    List {
        ordered: bool,
        /// The number of the first item (1 for unordered lists).
        start: u32,
        items: Vec<ListItem>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListItem {
    pub content: Vec<Inline>,
    /// Lists nested in this item (always `Block::List`).
    pub sub: Vec<Block>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inline {
    Text(String),
    /// A line break.
    Br,
    Em(Vec<Inline>),
    Strong(Vec<Inline>),
    Underline(Vec<Inline>),
    Strike(Vec<Inline>),
    Spoiler(Vec<Inline>),
    Code(String),
    /// The target is `http`, `https` or `harmony` and is shown next to the label.
    Link {
        label: Vec<Inline>,
        url: String,
    },
    /// `<@fid>`.
    Mention(String),
    /// `<@&id>`.
    Role(String),
    /// `<#id>`.
    Channel(String),
    /// `<:name:id>`.
    Emoji {
        name: String,
        id: String,
    },
    /// `@everyone`.
    Everyone,
}

/// Parses message text (spec §2.9.6).
#[must_use]
pub fn parse(text: &str) -> Document {
    block::parse_document(text)
}

impl Document {
    /// The text without formatting, for previews. Mentions show as `@fid`.
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        plain::document(self, &|_| None)
    }

    /// Like [`Document::to_plain_text`], with display names for mentioned users.
    #[must_use]
    pub fn to_plain_text_with(&self, name_of: &dyn Fn(&str) -> Option<String>) -> String {
        plain::document(self, name_of)
    }

    /// The AST as JSON, in the form of the spec's test vectors.
    #[must_use]
    pub fn to_json(&self) -> String {
        json::document(self)
    }

    /// Whether any user, role or `@everyone` mention occurs outside code.
    #[must_use]
    pub fn mentions(&self) -> Mentions {
        let mut m = Mentions::default();
        for b in &self.blocks {
            walk_block(b, &mut m);
        }
        m
    }
}

/// The mentions found in a document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mentions {
    pub users: Vec<String>,
    pub roles: Vec<String>,
    pub everyone: bool,
}

fn walk_block(b: &Block, m: &mut Mentions) {
    match b {
        Block::Paragraph(c) | Block::Heading { content: c, .. } => walk_inlines(c, m),
        Block::Quote(bs) => bs.iter().for_each(|b| walk_block(b, m)),
        Block::CodeBlock { .. } => {}
        Block::List { items, .. } => {
            for it in items {
                walk_inlines(&it.content, m);
                it.sub.iter().for_each(|b| walk_block(b, m));
            }
        }
    }
}

fn walk_inlines(c: &[Inline], m: &mut Mentions) {
    for i in c {
        match i {
            Inline::Mention(f) if !m.users.contains(f) => m.users.push(f.clone()),
            Inline::Role(r) if !m.roles.contains(r) => m.roles.push(r.clone()),
            Inline::Everyone => m.everyone = true,
            Inline::Em(c)
            | Inline::Strong(c)
            | Inline::Underline(c)
            | Inline::Strike(c)
            | Inline::Spoiler(c)
            | Inline::Link { label: c, .. } => walk_inlines(c, m),
            _ => {}
        }
    }
}

pub use block::code_ranges;

/// Whether `target` is a valid link target: `http`, `https` or `harmony`, at most 2048 bytes,
/// with no whitespace, control or bidirectional control characters (spec §2.9.6.5).
#[must_use]
pub fn is_valid_target(target: &str) -> bool {
    inline::valid_target(target)
}
