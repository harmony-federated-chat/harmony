// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Inline parsing (spec §2.9.6.3 and §2.9.6.4).

use std::collections::HashMap;

use crate::Inline;

const MAX_INLINE_DEPTH: usize = 8;
const MAX_TARGET: usize = 2048;

/// Parses one inline sequence. Line feeds in `src` become line breaks.
pub fn parse_inlines(src: &str, allow_links: bool) -> Vec<Inline> {
    let c: Vec<char> = src.chars().collect();
    let mut p = Parser::new(&c, allow_links);
    p.run();
    merge(p.out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    StarEm,
    StarStrong,
    UnderEm,
    Underline,
    Strike,
    Spoiler,
}

impl Kind {
    fn index(self) -> usize {
        self as usize
    }
    fn wrap(self, c: Vec<Inline>) -> Inline {
        match self {
            Kind::StarEm | Kind::UnderEm => Inline::Em(c),
            Kind::StarStrong => Inline::Strong(c),
            Kind::Underline => Inline::Underline(c),
            Kind::Strike => Inline::Strike(c),
            Kind::Spoiler => Inline::Spoiler(c),
        }
    }
}

struct Opener {
    kind: Kind,
    /// Index of its marker text in `out`.
    at: usize,
}

struct Parser<'a> {
    c: &'a [char],
    links: bool,
    out: Vec<Inline>,
    buf: String,
    stack: Vec<Opener>,
    open_count: [usize; 6],
    /// Start offsets of the maximal backtick runs, by run length.
    ticks: HashMap<usize, Vec<usize>>,
}

impl<'a> Parser<'a> {
    fn new(c: &'a [char], links: bool) -> Self {
        let mut ticks: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut i = 0;
        while i < c.len() {
            if c[i] == '`' {
                let len = run_len(c, i);
                ticks.entry(len).or_default().push(i);
                i += len;
            } else {
                i += 1;
            }
        }
        Self {
            c,
            links,
            out: vec![],
            buf: String::new(),
            stack: vec![],
            open_count: [0; 6],
            ticks,
        }
    }

    fn flush(&mut self) {
        if !self.buf.is_empty() {
            self.out.push(Inline::Text(std::mem::take(&mut self.buf)));
        }
    }

    fn push(&mut self, node: Inline) {
        self.flush();
        self.out.push(node);
    }

    fn run(&mut self) {
        let c = self.c;
        let n = c.len();
        let mut i = 0;
        while i < n {
            let ch = c[i];
            let used = match ch {
                '\\' => {
                    if c.get(i + 1).is_some_and(char::is_ascii_punctuation) {
                        self.buf.push(c[i + 1]);
                        2
                    } else {
                        self.buf.push('\\');
                        1
                    }
                }
                '`' => self.code_span(i),
                '<' => self.angle(i),
                '@' => self.everyone(i),
                'h' | 'H' if self.links => self.autolink(i),
                '[' if self.links => self.link(i),
                '*' | '_' | '~' | '|' => self.delimiters(i),
                '\n' => {
                    self.push(Inline::Br);
                    1
                }
                _ => {
                    self.buf.push(ch);
                    1
                }
            };
            i += used;
        }
        self.flush();
    }

    /// Returns the number of chars used.
    fn code_span(&mut self, i: usize) -> usize {
        let len = run_len(self.c, i);
        let close = self.ticks.get(&len).and_then(|starts| {
            let k = starts.partition_point(|s| *s < i + len);
            starts.get(k).copied()
        });
        let Some(close) = close else {
            self.buf.extend(std::iter::repeat_n('`', len));
            return len;
        };
        let mut s: String = self.c[i + len..close]
            .iter()
            .map(|ch| if *ch == '\n' { ' ' } else { *ch })
            .collect();
        if s.starts_with(' ') && s.ends_with(' ') && s.chars().any(|ch| ch != ' ') {
            s.pop();
            s.remove(0);
        }
        self.push(Inline::Code(s));
        close + len - i
    }

    fn angle(&mut self, i: usize) -> usize {
        let c = self.c;
        let limit = (i + 1 + MAX_TARGET + 2).min(c.len());
        let mut j = i + 1;
        while j < limit && c[j] != '>' && c[j] != '<' && !c[j].is_whitespace() {
            j += 1;
        }
        if j >= limit || c[j] != '>' {
            self.buf.push('<');
            return 1;
        }
        let inner: String = c[i + 1..j].iter().collect();
        let node = if let Some(id) = inner.strip_prefix("@&") {
            valid_id(id).then(|| Inline::Role(id.to_owned()))
        } else if let Some(fid) = inner.strip_prefix('@') {
            (!fid.is_empty() && !fid.starts_with('&') && fid.chars().count() <= 256)
                .then(|| Inline::Mention(fid.to_owned()))
        } else if let Some(id) = inner.strip_prefix('#') {
            valid_id(id).then(|| Inline::Channel(id.to_owned()))
        } else if let Some(rest) = inner.strip_prefix(':') {
            rest.split_once(':').and_then(|(name, id)| {
                (valid_emoji_name(name) && valid_id(id)).then(|| Inline::Emoji {
                    name: name.to_owned(),
                    id: id.to_owned(),
                })
            })
        } else if self.links && valid_target(&inner) {
            Some(Inline::Link {
                label: vec![Inline::Text(inner.clone())],
                url: inner,
            })
        } else {
            None
        };
        if let Some(node) = node {
            self.push(node);
            j + 1 - i
        } else {
            self.buf.push('<');
            1
        }
    }

    fn everyone(&mut self, i: usize) -> usize {
        const WORD: [char; 9] = ['@', 'e', 'v', 'e', 'r', 'y', 'o', 'n', 'e'];
        let c = self.c;
        let word = |ch: char| ch.is_alphanumeric() || ch == '_';
        if c[i..].starts_with(&WORD)
            && !(i > 0 && word(c[i - 1]))
            && !c.get(i + WORD.len()).is_some_and(|ch| word(*ch))
        {
            self.push(Inline::Everyone);
            WORD.len()
        } else {
            self.buf.push('@');
            1
        }
    }

    fn autolink(&mut self, i: usize) -> usize {
        let c = self.c;
        let starts = |scheme: &str| {
            c.len() >= i + scheme.len()
                && c[i..i + scheme.len()]
                    .iter()
                    .zip(scheme.chars())
                    .all(|(a, b)| a.to_ascii_lowercase() == b)
        };
        let bad_prefix = i > 0 && c[i - 1].is_alphanumeric();
        if bad_prefix || !(starts("http://") || starts("https://") || starts("harmony://")) {
            self.buf.push(c[i]);
            return 1;
        }
        let limit = (i + MAX_TARGET + 1).min(c.len());
        let mut j = i;
        while j < limit && !c[j].is_whitespace() && !c[j].is_control() && c[j] != '<' {
            j += 1;
        }
        let mut end = j;
        let count = |ch: char| c[i..j].iter().filter(|x| **x == ch).count();
        let (round_open, mut round_close) = (count('('), count(')'));
        let (sq_open, mut sq_close) = (count('['), count(']'));
        while end > i {
            let last = c[end - 1];
            if last == ')' && round_close > round_open {
                round_close -= 1;
            } else if last == ']' && sq_close > sq_open {
                sq_close -= 1;
            } else if !".,;:!?'\"*_~|".contains(last) {
                break;
            }
            end -= 1;
        }
        let url: String = c[i..end].iter().collect();
        if valid_target(&url) {
            self.push(Inline::Link {
                label: vec![Inline::Text(url.clone())],
                url,
            });
            end - i
        } else {
            self.buf.push(c[i]);
            1
        }
    }

    fn link(&mut self, i: usize) -> usize {
        let c = self.c;
        let fail = |p: &mut Self| {
            p.buf.push('[');
            1
        };
        // The label: up to the first unescaped `]`, with no unescaped `[`.
        let mut j = i + 1;
        loop {
            match c.get(j) {
                None | Some('[') => return fail(self),
                Some('\\') => j += 2,
                Some(']') => break,
                Some(_) => j += 1,
            }
        }
        if j == i + 1 || c.get(j + 1) != Some(&'(') {
            return fail(self);
        }
        // The target: up to the matching `)`.
        let start = j + 2;
        let limit = (start + MAX_TARGET + 1).min(c.len());
        let mut k = start;
        let mut depth = 0usize;
        while k < limit {
            match c[k] {
                ch if ch.is_whitespace() => return fail(self),
                '(' => depth += 1,
                ')' if depth == 0 => break,
                ')' => depth -= 1,
                _ => {}
            }
            k += 1;
        }
        if k >= limit {
            return fail(self);
        }
        let url: String = c[start..k].iter().collect();
        if !valid_target(&url) {
            return fail(self);
        }
        let label_src: String = c[i + 1..j].iter().collect();
        let label = parse_inlines(&label_src, false);
        self.push(Inline::Link { label, url });
        k + 1 - i
    }

    fn delimiters(&mut self, i: usize) -> usize {
        let c = self.c;
        let ch = c[i];
        let r = run_of(c, i, ch);
        let kinds: Option<&[Kind]> = match (ch, r) {
            ('*', 1) => Some(&[Kind::StarEm]),
            ('*', 2) => Some(&[Kind::StarStrong]),
            ('*', 3) => Some(&[Kind::StarStrong, Kind::StarEm]),
            ('_', 1) => Some(&[Kind::UnderEm]),
            ('_', 2) => Some(&[Kind::Underline]),
            ('_', 3) => Some(&[Kind::Underline, Kind::UnderEm]),
            ('~', 2) => Some(&[Kind::Strike]),
            ('|', 2) => Some(&[Kind::Spoiler]),
            _ => None,
        };
        let Some(kinds) = kinds else {
            self.buf.extend(std::iter::repeat_n(ch, r));
            return r;
        };
        let prev = i.checked_sub(1).map(|p| c[p]);
        let next = c.get(i + r).copied();
        let mut can_open = next.is_some_and(|n| !n.is_whitespace());
        let mut can_close = prev.is_some_and(|p| !p.is_whitespace());
        if ch == '_' {
            can_open &= !prev.is_some_and(char::is_alphanumeric);
            can_close &= !next.is_some_and(char::is_alphanumeric);
        }
        let order: Vec<Kind> = if can_close {
            kinds.iter().rev().copied().collect()
        } else {
            kinds.to_vec()
        };
        for kind in order {
            let marker = match kind {
                Kind::StarEm => "*".to_owned(),
                Kind::UnderEm => "_".to_owned(),
                _ => ch.to_string().repeat(2),
            };
            if can_close && self.open_count[kind.index()] > 0 {
                self.close(kind);
            } else if can_open && self.stack.len() < MAX_INLINE_DEPTH {
                self.flush();
                self.out.push(Inline::Text(marker));
                self.stack.push(Opener {
                    kind,
                    at: self.out.len() - 1,
                });
                self.open_count[kind.index()] += 1;
            } else {
                self.buf.push_str(&marker);
            }
        }
        r
    }

    /// Closes the nearest open token of `kind`; the tokens opened after it become literal.
    fn close(&mut self, kind: Kind) {
        self.flush();
        let j = self
            .stack
            .iter()
            .rposition(|o| o.kind == kind)
            .expect("counted as open");
        let at = self.stack[j].at;
        for o in self.stack.drain(j..) {
            self.open_count[o.kind.index()] -= 1;
        }
        let inner = self.out.split_off(at + 1);
        self.out.pop();
        self.out.push(kind.wrap(inner));
    }
}

fn run_len(c: &[char], i: usize) -> usize {
    run_of(c, i, c[i])
}

fn run_of(c: &[char], i: usize, ch: char) -> usize {
    c[i..].iter().take_while(|x| **x == ch).count()
}

fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric())
}

fn valid_emoji_name(name: &str) -> bool {
    (2..=32).contains(&name.len()) && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether `t` is a valid link target (spec §2.9.6.5).
pub fn valid_target(t: &str) -> bool {
    if t.len() > MAX_TARGET {
        return false;
    }
    let lower = t.get(..t.len().min(10)).unwrap_or("").to_ascii_lowercase();
    let rest = ["http://", "https://", "harmony://"]
        .iter()
        .find(|s| lower.starts_with(**s))
        .map(|s| &t[s.len()..]);
    let Some(rest) = rest else {
        return false;
    };
    !rest.is_empty()
        && t.chars().all(|c| {
            !(c.is_whitespace()
                || c.is_control()
                || c == '<'
                || c == '>'
                || matches!(u32::from(c), 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069))
        })
}

/// Merges adjacent text nodes and drops empty ones, at every level.
fn merge(nodes: Vec<Inline>) -> Vec<Inline> {
    let mut out: Vec<Inline> = Vec::with_capacity(nodes.len());
    for n in nodes {
        let n = match n {
            Inline::Em(c) => Inline::Em(merge(c)),
            Inline::Strong(c) => Inline::Strong(merge(c)),
            Inline::Underline(c) => Inline::Underline(merge(c)),
            Inline::Strike(c) => Inline::Strike(merge(c)),
            Inline::Spoiler(c) => Inline::Spoiler(merge(c)),
            other => other,
        };
        match (out.last_mut(), n) {
            (_, Inline::Text(t)) if t.is_empty() => {}
            (Some(Inline::Text(prev)), Inline::Text(t)) => prev.push_str(&t),
            (_, n) => out.push(n),
        }
    }
    out
}
