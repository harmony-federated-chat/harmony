// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The normative vectors of spec §2.9.6.7, plus hostile and generated input.

use harmony_markdown::{Block, Document, Inline, parse};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../docs/spec/markdown-vectors.json");

#[test]
fn the_spec_vectors_pass() {
    let vectors: Vec<Value> = serde_json::from_str(VECTORS).unwrap();
    assert!(vectors.len() > 100);
    let mut failed = vec![];
    for v in &vectors {
        let name = v["name"].as_str().unwrap();
        let input = v["input"].as_str().unwrap();
        let doc = parse(input);
        let got: Value = serde_json::from_str(&doc.to_json()).unwrap();
        if got != v["ast"] {
            failed.push(format!("{name}: AST\n  want {}\n  got  {got}", v["ast"]));
        } else if doc.to_plain_text() != v["plain"].as_str().unwrap() {
            failed.push(format!(
                "{name}: plain\n  want {:?}\n  got  {:?}",
                v["plain"],
                doc.to_plain_text()
            ));
        }
    }
    assert!(
        failed.is_empty(),
        "{} failed:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

#[test]
fn plain_text_uses_display_names() {
    let d = parse("hi <@ada@x.org> and **<@bob@x.org>**");
    let names = |f: &str| (f == "ada@x.org").then(|| "Ada".to_owned());
    assert_eq!(d.to_plain_text_with(&names), "hi @Ada and @bob@x.org");
}

#[test]
fn mentions_ignore_code() {
    let d = parse("<@a@x.org> `<@b@x.org>` <@&r1> @everyone\n```\n<@c@x.org>\n```");
    let m = d.mentions();
    assert_eq!(m.users, ["a@x.org"]);
    assert_eq!(m.roles, ["r1"]);
    assert!(m.everyone);
}

// ---- hostile input ----

/// A small deterministic generator, so the tests need no dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
}

const PIECES: &[&str] = &[
    "*",
    "**",
    "***",
    "_",
    "__",
    "~~",
    "~",
    "||",
    "|",
    "`",
    "``",
    "```",
    "\n",
    "\n\n",
    " ",
    "\\",
    "[",
    "]",
    "(",
    ")",
    "](",
    "<",
    ">",
    "<@",
    "<@&",
    "<#",
    "<:",
    "@everyone",
    "https://a.org",
    "http://",
    "# ",
    "## ",
    "#### ",
    "> ",
    ">",
    "- ",
    "* ",
    "1. ",
    "12) ",
    "  ",
    "\t",
    "a",
    "bc",
    "x_y",
    "👍",
    "\u{202e}",
    "\r",
    "\0",
    "<@a@x.org>",
    "[a](https://a.org)",
    "!",
];

fn generate(rng: &mut Rng, pieces: usize) -> String {
    (0..pieces)
        .map(|_| PIECES[rng.below(PIECES.len())])
        .collect()
}

fn inline_depth(c: &[Inline]) -> usize {
    c.iter()
        .map(|i| match i {
            Inline::Em(c)
            | Inline::Strong(c)
            | Inline::Underline(c)
            | Inline::Strike(c)
            | Inline::Spoiler(c)
            | Inline::Link { label: c, .. } => 1 + inline_depth(c),
            _ => 0,
        })
        .max()
        .unwrap_or(0)
}

fn block_depth(b: &Block) -> usize {
    match b {
        Block::Paragraph(c) | Block::Heading { content: c, .. } => inline_depth(c),
        Block::CodeBlock { .. } => 0,
        Block::Quote(bs) => 1 + bs.iter().map(block_depth).max().unwrap_or(0),
        Block::List { items, .. } => {
            1 + items
                .iter()
                .map(|it| {
                    inline_depth(&it.content).max(it.sub.iter().map(block_depth).max().unwrap_or(0))
                })
                .max()
                .unwrap_or(0)
        }
    }
}

fn count_blocks(bs: &[Block]) -> usize {
    bs.iter()
        .map(|b| match b {
            Block::Quote(c) => 1 + count_blocks(c),
            Block::List { items, .. } => {
                1 + items.iter().map(|i| count_blocks(&i.sub)).sum::<usize>()
            }
            _ => 1,
        })
        .sum()
}

fn check_bounds(input: &str, doc: &Document) {
    let json = doc.to_json();
    assert!(
        json.len() < input.len() * 40 + 4096,
        "output too big: {} for {}",
        json.len(),
        input.len()
    );
    assert!(doc.to_plain_text().len() < input.len() * 4 + 4096);
    // Containers 4 deep, inlines 8 deep in an inline sequence and 8 more in a link label.
    let depth = doc.blocks.iter().map(block_depth).max().unwrap_or(0);
    assert!(depth <= 4 + 17, "depth {depth}");
    // 128 blocks, plus the tails each container or the input limit may add.
    assert!(
        count_blocks(&doc.blocks) <= 128 + 8,
        "{} blocks",
        count_blocks(&doc.blocks)
    );
    // The JSON is valid.
    serde_json::from_str::<Value>(&json).unwrap();
}

#[test]
fn random_input_never_panics_and_stays_bounded() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for round in 0..3000 {
        let n = 1 + rng.below(if round % 10 == 0 { 3000 } else { 80 });
        let input = generate(&mut rng, n);
        let doc = parse(&input);
        check_bounds(&input, &doc);
    }
}

#[test]
fn arbitrary_unicode_never_panics() {
    let mut rng = Rng(42);
    for _ in 0..2000 {
        let len = rng.below(200);
        let s: String = (0..len)
            .filter_map(|_| char::from_u32(u32::try_from(rng.below(0x11_0000)).unwrap()))
            .collect();
        check_bounds(&s, &parse(&s));
    }
}

#[test]
fn pathological_input_is_fast_and_bounded() {
    let big = 16_384;
    let cases: Vec<String> = vec![
        "*a ".repeat(big / 3),
        "*_~|".repeat(big / 4),
        "**a _b ~~c ||d ".repeat(big / 15),
        "[".repeat(big),
        "[a](".repeat(big / 4),
        "[a](https://a.org ".repeat(big / 18),
        "`".repeat(big),
        "`a``b```c````".repeat(big / 13),
        "```x\n".repeat(big / 5),
        "````\n```\n".repeat(big / 9),
        "> ".repeat(big / 2),
        ">\n".repeat(big / 2),
        "- ".repeat(big / 2),
        "- a\n".repeat(big / 4),
        format!("{}a", "  - a\n".repeat(big / 6)),
        (0..200).fold(String::new(), |acc, i| acc + &" ".repeat(i) + "- a\n"),
        "http://".repeat(big / 7),
        "<@".repeat(big / 2),
        "<".repeat(big),
        "\\".repeat(big),
        "# a\n".repeat(big / 4),
        "||".repeat(big / 2),
        "*".repeat(big),
        "a_b_".repeat(big / 4),
        "(".repeat(big),
        "[a](https://a.org/".to_owned() + &"(".repeat(big),
        "<@a>".repeat(big / 4),
    ];
    for input in &cases {
        let t = std::time::Instant::now();
        let doc = parse(input);
        let took = t.elapsed();
        check_bounds(input, &doc);
        assert!(
            took.as_millis() < 1500,
            "{took:?} for {:?}",
            &input[..input.len().min(30)]
        );
    }
}

#[test]
fn input_over_the_limit_keeps_its_tail_as_text() {
    let input = format!("**a**\n{}\n**tail**", "x".repeat(20_000));
    let doc = parse(&input);
    let Some(Block::Paragraph(last)) = doc.blocks.last() else {
        panic!("no tail paragraph")
    };
    assert!(
        last.iter()
            .all(|i| matches!(i, Inline::Text(_) | Inline::Br))
    );
    let expected = input.replacen("**a**", "a", 1).replace('\n', "");
    assert_eq!(doc.to_plain_text().replace('\n', ""), expected);
}

#[test]
fn code_ranges_cover_fences_and_spans() {
    let s = "a `b` c\n```\nx\n```\n``d`e`` f `g";
    let found: Vec<&str> = harmony_markdown::code_ranges(s)
        .into_iter()
        .map(|r| &s[r])
        .collect();
    assert_eq!(found, ["`b`", "```\nx\n```", "``d`e``"]);
}
