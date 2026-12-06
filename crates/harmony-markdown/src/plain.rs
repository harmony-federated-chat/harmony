// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Plain text without formatting (spec §2.9.6.6).

use std::fmt::Write;

use crate::{Block, Document, Inline};

type Names<'a> = &'a dyn Fn(&str) -> Option<String>;

/// What a spoiler shows in plain text.
const SPOILER: &str = "▮▮▮";

pub fn document(d: &Document, names: Names) -> String {
    let mut parts = vec![];
    for b in &d.blocks {
        parts.push(block(b, 0, names));
    }
    parts.join("\n")
}

fn block(b: &Block, level: usize, names: Names) -> String {
    match b {
        Block::Paragraph(c) | Block::Heading { content: c, .. } => inlines(c, names),
        Block::Quote(bs) => bs
            .iter()
            .map(|b| block(b, 0, names))
            .collect::<Vec<_>>()
            .join("\n"),
        Block::CodeBlock { text, .. } => text.clone(),
        Block::List {
            ordered,
            start,
            items,
        } => {
            let mut lines = vec![];
            for (i, it) in items.iter().enumerate() {
                let mark = if *ordered {
                    format!("{}. ", u64::from(*start) + i as u64)
                } else {
                    "• ".to_owned()
                };
                lines.push(format!(
                    "{}{mark}{}",
                    "  ".repeat(level),
                    inlines(&it.content, names)
                ));
                for s in &it.sub {
                    lines.push(block(s, level + 1, names));
                }
            }
            lines.join("\n")
        }
    }
}

fn inlines(c: &[Inline], names: Names) -> String {
    let mut out = String::new();
    for i in c {
        match i {
            Inline::Text(t) | Inline::Code(t) => out.push_str(t),
            Inline::Br => out.push('\n'),
            Inline::Em(c) | Inline::Strong(c) | Inline::Underline(c) | Inline::Strike(c) => {
                out.push_str(&inlines(c, names));
            }
            Inline::Spoiler(_) => out.push_str(SPOILER),
            Inline::Link { label, url } => {
                let l = inlines(label, names);
                if l == *url {
                    out.push_str(url);
                } else {
                    let _ = write!(out, "{l} ({url})");
                }
            }
            Inline::Mention(f) => {
                out.push('@');
                out.push_str(&names(f).unwrap_or_else(|| f.clone()));
            }
            Inline::Role(_) => out.push_str("@role"),
            Inline::Channel(_) => out.push_str("#channel"),
            Inline::Emoji { name, .. } => {
                out.push(':');
                out.push_str(name);
                out.push(':');
            }
            Inline::Everyone => out.push_str("@everyone"),
        }
    }
    out
}
