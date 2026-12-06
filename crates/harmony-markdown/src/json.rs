// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The JSON form of the AST (spec §2.9.6.6), written by hand to stay free of dependencies.

use std::fmt::Write;

use crate::{Block, Document, Inline};

pub fn document(d: &Document) -> String {
    let mut out = String::new();
    blocks(&d.blocks, &mut out);
    out
}

fn string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn list<T>(items: &[T], out: &mut String, mut each: impl FnMut(&T, &mut String)) {
    out.push('[');
    for (i, it) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        each(it, out);
    }
    out.push(']');
}

fn blocks(bs: &[Block], out: &mut String) {
    list(bs, out, block);
}

fn inlines(c: &[Inline], out: &mut String) {
    list(c, out, inline);
}

fn block(b: &Block, out: &mut String) {
    match b {
        Block::Paragraph(c) => {
            out.push_str("{\"t\":\"paragraph\",\"c\":");
            inlines(c, out);
        }
        Block::Heading { level, content } => {
            let _ = write!(out, "{{\"t\":\"heading\",\"level\":{level},\"c\":");
            inlines(content, out);
        }
        Block::Quote(c) => {
            out.push_str("{\"t\":\"quote\",\"c\":");
            blocks(c, out);
        }
        Block::CodeBlock { lang, text } => {
            out.push_str("{\"t\":\"code_block\",\"lang\":");
            match lang {
                Some(l) => string(l, out),
                None => out.push_str("null"),
            }
            out.push_str(",\"text\":");
            string(text, out);
        }
        Block::List {
            ordered,
            start,
            items,
        } => {
            let _ = write!(
                out,
                "{{\"t\":\"list\",\"ordered\":{ordered},\"start\":{start},\"items\":"
            );
            list(items, out, |it, out| {
                out.push_str("{\"c\":");
                inlines(&it.content, out);
                out.push_str(",\"sub\":");
                blocks(&it.sub, out);
                out.push('}');
            });
        }
    }
    out.push('}');
}

fn inline(i: &Inline, out: &mut String) {
    let group = |tag: &str, c: &[Inline], out: &mut String| {
        let _ = write!(out, "{{\"t\":\"{tag}\",\"c\":");
        inlines(c, out);
        out.push('}');
    };
    let leaf = |tag: &str, key: &str, v: &str, out: &mut String| {
        let _ = write!(out, "{{\"t\":\"{tag}\",\"{key}\":");
        string(v, out);
        out.push('}');
    };
    match i {
        Inline::Text(v) => leaf("text", "v", v, out),
        Inline::Br => out.push_str("{\"t\":\"br\"}"),
        Inline::Em(c) => group("em", c, out),
        Inline::Strong(c) => group("strong", c, out),
        Inline::Underline(c) => group("underline", c, out),
        Inline::Strike(c) => group("strike", c, out),
        Inline::Spoiler(c) => group("spoiler", c, out),
        Inline::Code(v) => leaf("code", "v", v, out),
        Inline::Link { label, url } => {
            out.push_str("{\"t\":\"link\",\"c\":");
            inlines(label, out);
            out.push_str(",\"url\":");
            string(url, out);
            out.push('}');
        }
        Inline::Mention(f) => leaf("mention", "fid", f, out),
        Inline::Role(id) => leaf("role", "id", id, out),
        Inline::Channel(id) => leaf("channel", "id", id, out),
        Inline::Emoji { name, id } => {
            out.push_str("{\"t\":\"emoji\",\"name\":");
            string(name, out);
            out.push_str(",\"id\":");
            string(id, out);
            out.push('}');
        }
        Inline::Everyone => out.push_str("{\"t\":\"everyone\"}"),
    }
}
