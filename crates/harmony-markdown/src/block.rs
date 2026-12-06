// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Block parsing (spec §2.9.6.1 and §2.9.6.2).

use crate::inline::parse_inlines;
use crate::{Block, Document, Inline, ListItem};

const MAX_INPUT: usize = 16_384;
const MAX_BLOCKS: usize = 128;
const MAX_CONTAINER_DEPTH: usize = 4;

pub fn parse_document(text: &str) -> Document {
    let norm = text
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\0', "\u{FFFD}");
    let mut cut = norm.len().min(MAX_INPUT);
    while !norm.is_char_boundary(cut) {
        cut -= 1;
    }
    let (head, tail) = norm.split_at(cut);
    let lines: Vec<&str> = head.split('\n').collect();
    let mut p = Parser { count: 0 };
    let mut blocks = p.blocks(&lines, 0);
    let tail: Vec<&str> = tail.split('\n').collect();
    if let Some(b) = literal(&tail) {
        blocks.push(b);
    }
    Document { blocks }
}

/// The lines as one paragraph of literal text (no syntax), without leading or trailing blank
/// lines; `None` if nothing is left.
fn literal(lines: &[&str]) -> Option<Block> {
    let first = lines.iter().position(|l| !is_blank(l))?;
    let last = lines.iter().rposition(|l| !is_blank(l))?;
    let mut out = vec![];
    for (i, l) in lines[first..=last].iter().enumerate() {
        if i > 0 {
            out.push(Inline::Br);
        }
        if !l.is_empty() {
            out.push(Inline::Text((*l).to_owned()));
        }
    }
    Some(Block::Paragraph(out))
}

fn is_blank(l: &str) -> bool {
    l.chars().all(|c| c == ' ' || c == '\t')
}

/// Byte ranges of `text` that are code (fenced blocks and inline code spans), for composers that
/// must leave code alone (for example when turning `@name` into `<@fid>`). It follows the block
/// and code span rules of the spec but ignores quotes and list items, so it is an approximation
/// of [`parse`](crate::parse). `text` must use `LF` line ends.
#[must_use]
pub fn code_ranges(text: &str) -> Vec<std::ops::Range<usize>> {
    let norm = text;
    let mut starts = vec![];
    let mut lines = vec![];
    let mut at = 0;
    for l in norm.split('\n') {
        starts.push(at);
        lines.push(l);
        at += l.len() + 1;
    }
    let fences = fence_lines(&lines);
    let mut out = vec![];
    // Runs of ordinary lines (inline code spans do not cross blank lines or fences).
    let mut seg: Option<(usize, usize)> = None;
    let flush = |seg: &mut Option<(usize, usize)>, out: &mut Vec<std::ops::Range<usize>>| {
        if let Some((a, b)) = seg.take() {
            inline_code_ranges(&norm[a..b], a, out);
        }
    };
    let mut i = 0;
    while i < lines.len() {
        let fence = fence_open(lines[i]).and_then(|(n, _)| fence_close(&fences, i, n));
        if let Some(close) = fence {
            flush(&mut seg, &mut out);
            out.push(starts[i]..(starts[close] + lines[close].len()).min(norm.len()));
            i = close + 1;
        } else if is_blank(lines[i]) {
            flush(&mut seg, &mut out);
            i += 1;
        } else {
            let end = starts[i] + lines[i].len();
            seg = Some((seg.map_or(starts[i], |s| s.0), end));
            i += 1;
        }
    }
    flush(&mut seg, &mut out);
    out
}

fn inline_code_ranges(src: &str, base: usize, out: &mut Vec<std::ops::Range<usize>>) {
    let bytes = src.as_bytes();
    let mut runs: Vec<(usize, usize)> = vec![];
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let n = bytes[i..].iter().take_while(|c| **c == b'`').count();
            runs.push((i, n));
            i += n;
        } else {
            i += 1;
        }
    }
    let mut k = 0;
    while k < runs.len() {
        let (start, n) = runs[k];
        if let Some(j) = (k + 1..runs.len()).find(|j| runs[*j].1 == n) {
            out.push(base + start..base + runs[j].0 + n);
            k = j + 1;
        } else {
            k += 1;
        }
    }
}

struct Parser {
    count: usize,
}

struct ItemLine<'a> {
    indent: usize,
    ordered: bool,
    start: u32,
    text: &'a str,
}

struct RawList {
    ordered: bool,
    start: u32,
    indent: usize,
    items: Vec<(String, Vec<Block>)>,
}

impl RawList {
    fn finish(self) -> Block {
        Block::List {
            ordered: self.ordered,
            start: self.start,
            items: self
                .items
                .into_iter()
                .map(|(text, sub)| ListItem {
                    content: parse_inlines(&text, true),
                    sub,
                })
                .collect(),
        }
    }
}

impl Parser {
    fn blocks(&mut self, lines: &[&str], depth: usize) -> Vec<Block> {
        let fences = fence_lines(lines);
        let mut out = vec![];
        let mut i = 0;
        while i < lines.len() {
            let line = lines[i];
            if is_blank(line) {
                i += 1;
                continue;
            }
            if self.count >= MAX_BLOCKS {
                out.extend(literal(&lines[i..]));
                break;
            }
            if let Some((close, lang)) =
                fence_open(line).and_then(|(n, lang)| Some((fence_close(&fences, i, n)?, lang)))
            {
                self.count += 1;
                out.push(Block::CodeBlock {
                    lang,
                    text: lines[i + 1..close].join("\n"),
                });
                i = close + 1;
                continue;
            }
            if let Some((level, text)) = heading(line) {
                self.count += 1;
                out.push(Block::Heading {
                    level,
                    content: parse_inlines(text, true),
                });
                i += 1;
                continue;
            }
            if depth < MAX_CONTAINER_DEPTH && line.starts_with('>') {
                let mut inner = vec![];
                while i < lines.len() && lines[i].starts_with('>') {
                    let rest = &lines[i][1..];
                    inner.push(rest.strip_prefix(' ').unwrap_or(rest));
                    i += 1;
                }
                self.count += 1;
                let content = self.blocks(&inner, depth + 1);
                out.push(Block::Quote(content));
                continue;
            }
            if let Some(first) = item_line(line).filter(|_| depth < MAX_CONTAINER_DEPTH) {
                i = self.list(lines, i, first, depth, &fences, &mut out);
                continue;
            }
            // A paragraph.
            let mut text = line.trim().to_owned();
            let mut j = i + 1;
            while j < lines.len()
                && !is_blank(lines[j])
                && !Self::starts_block(lines[j], j, depth, &fences)
            {
                text.push('\n');
                text.push_str(lines[j].trim());
                j += 1;
            }
            self.count += 1;
            out.push(Block::Paragraph(parse_inlines(&text, true)));
            i = j;
        }
        out
    }

    /// Whether `line` (number `at`) interrupts a paragraph or list item.
    fn starts_block(line: &str, at: usize, depth: usize, fences: &[(usize, usize)]) -> bool {
        Self::ends_list(line, at, depth, fences)
            || (depth < MAX_CONTAINER_DEPTH && item_line(line).is_some())
    }

    /// Whether `line` starts a block other than a list.
    fn ends_list(line: &str, at: usize, depth: usize, fences: &[(usize, usize)]) -> bool {
        heading(line).is_some()
            || fence_open(line).is_some_and(|(n, _)| fence_close(fences, at, n).is_some())
            || (depth < MAX_CONTAINER_DEPTH && line.starts_with('>'))
    }

    /// Parses the list starting at line `i`, pushes it to `out`, returns the next line.
    fn list(
        &mut self,
        lines: &[&str],
        mut i: usize,
        first: ItemLine,
        depth: usize,
        fences: &[(usize, usize)],
        out: &mut Vec<Block>,
    ) -> usize {
        let mut stack: Vec<RawList> = vec![];
        let close_top = |stack: &mut Vec<RawList>, out: &mut Vec<Block>| {
            let list = stack.pop().expect("a list is open").finish();
            match stack.last_mut() {
                Some(parent) => parent.items.last_mut().expect("has an item").1.push(list),
                None => out.push(list),
            }
        };
        let mut next = Some(first);
        while i < lines.len() {
            let line = lines[i];
            let item = if let Some(it) = next.take() {
                it
            } else {
                if is_blank(line) || Self::ends_list(line, i, depth, fences) {
                    break;
                }
                if let Some(it) = item_line(line) {
                    it
                } else {
                    // A continuation of the last item.
                    let top = stack.last_mut().expect("a list is open");
                    let text = &mut top.items.last_mut().expect("has an item").0;
                    text.push('\n');
                    text.push_str(line.trim());
                    i += 1;
                    continue;
                }
            };
            while stack.len() > 1 && stack.last().is_some_and(|l| l.indent > item.indent) {
                close_top(&mut stack, out);
            }
            let text = (item.text.to_owned(), vec![]);
            let new_list = |indent| RawList {
                ordered: item.ordered,
                start: item.start,
                indent,
                items: vec![text.clone()],
            };
            let nest_ok = depth + stack.len() < MAX_CONTAINER_DEPTH && self.count < MAX_BLOCKS;
            match stack.last_mut() {
                None => {
                    self.count += 1;
                    stack.push(new_list(item.indent));
                }
                Some(top) => {
                    if item.indent > top.indent && nest_ok {
                        self.count += 1;
                        stack.push(new_list(item.indent));
                    } else if top.ordered == item.ordered {
                        top.items.push(text);
                    } else {
                        let indent = top.indent;
                        close_top(&mut stack, out);
                        self.count += 1;
                        stack.push(new_list(indent));
                    }
                }
            }
            i += 1;
        }
        while !stack.is_empty() {
            close_top(&mut stack, out);
        }
        i
    }
}

/// Lines that hold only backticks (3 or more): the possible ends of a fenced code block, as
/// (line, number of backticks).
fn fence_lines(lines: &[&str]) -> Vec<(usize, usize)> {
    lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| {
            let t = l.trim_end_matches([' ', '\t']);
            let n = t.len();
            (n >= 3 && t.bytes().all(|b| b == b'`')).then_some((i, n))
        })
        .collect()
}

/// The line that closes a fence of `n` backticks opened at line `at`.
fn fence_close(fences: &[(usize, usize)], at: usize, n: usize) -> Option<usize> {
    let k = fences.partition_point(|(i, _)| *i <= at);
    fences[k..].iter().find(|(_, m)| *m >= n).map(|(i, _)| *i)
}

/// A fence opener: the number of backticks and the language tag.
fn fence_open(line: &str) -> Option<(usize, Option<String>)> {
    let n = line.bytes().take_while(|b| *b == b'`').count();
    if n < 3 {
        return None;
    }
    let info = line[n..].trim_matches([' ', '\t']);
    if info.is_empty() {
        return Some((n, None));
    }
    let ok = info.len() <= 32
        && info
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+#.-".contains(&b));
    ok.then(|| (n, Some(info.to_owned())))
}

fn heading(line: &str) -> Option<(u8, &str)> {
    let n = line.bytes().take_while(|b| *b == b'#').count();
    if !(1..=3).contains(&n) {
        return None;
    }
    let rest = line[n..].strip_prefix([' ', '\t'])?;
    let text = rest.trim();
    (!text.is_empty()).then(|| (u8::try_from(n).expect("at most 3"), text))
}

fn item_line(line: &str) -> Option<ItemLine<'_>> {
    let mut indent = 0;
    let mut pos = 0;
    for b in line.bytes() {
        match b {
            b' ' => indent += 1,
            b'\t' => indent += 4,
            _ => break,
        }
        pos += 1;
    }
    let rest = &line[pos..];
    let b = rest.as_bytes();
    let (ordered, start, marker_len) = match b.first()? {
        b'-' | b'*' | b'+' => (false, 1, 1),
        b'0'..=b'9' => {
            let digits = b.iter().take_while(|c| c.is_ascii_digit()).count();
            if digits > 9 || !matches!(b.get(digits), Some(b'.' | b')')) {
                return None;
            }
            (true, rest[..digits].parse().ok()?, digits + 1)
        }
        _ => return None,
    };
    let after = rest[marker_len..].strip_prefix([' ', '\t'])?;
    let text = after.trim();
    (!text.is_empty()).then_some(ItemLine {
        indent,
        ordered,
        start,
        text,
    })
}
