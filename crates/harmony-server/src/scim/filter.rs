// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! SCIM filters (RFC 7644 section 3.4.2.2): a parser into an AST, an
//! evaluator over JSON values (used for PATCH value filters) and a translation
//! into SQL conditions with bound parameters (used for listing).
//!
//! Not supported: `valuePath` filters such as `emails[type eq "work"]` inside
//! a filter. They are rejected as `invalidFilter`.

use std::fmt;

use serde_json::Value;
use sqlx::{Postgres, QueryBuilder};

/// Why a filter was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterError(pub String);

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FilterError {}

fn err<T>(message: impl Into<String>) -> Result<T, FilterError> {
    Err(FilterError(message.into()))
}

/// A comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Equal.
    Eq,
    /// Not equal.
    Ne,
    /// Contains.
    Co,
    /// Starts with.
    Sw,
    /// Ends with.
    Ew,
    /// Greater than.
    Gt,
    /// Greater than or equal.
    Ge,
    /// Less than.
    Lt,
    /// Less than or equal.
    Le,
}

impl Op {
    fn parse(word: &str) -> Option<Self> {
        Some(match word.to_ascii_lowercase().as_str() {
            "eq" => Self::Eq,
            "ne" => Self::Ne,
            "co" => Self::Co,
            "sw" => Self::Sw,
            "ew" => Self::Ew,
            "gt" => Self::Gt,
            "ge" => Self::Ge,
            "lt" => Self::Lt,
            "le" => Self::Le,
            _ => return None,
        })
    }
}

/// An attribute path such as `userName`, `name.givenName` or
/// `urn:ietf:params:scim:schemas:core:2.0:User:userName`. Names are kept
/// lowercase because SCIM attribute names are case-insensitive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrPath {
    /// The attribute name, lowercase.
    pub name: String,
    /// The sub-attribute name, lowercase.
    pub sub: Option<String>,
}

/// A literal value of a comparison.
#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    /// A string.
    Str(String),
    /// A number.
    Num(serde_json::Number),
    /// `true` or `false`.
    Bool(bool),
    /// `null`.
    Null,
}

/// A parsed filter.
#[derive(Debug, Clone, PartialEq)]
pub enum Filter {
    /// `attr op value`.
    Cmp(AttrPath, Op, Literal),
    /// `attr pr`.
    Present(AttrPath),
    /// Both sides match.
    And(Box<Filter>, Box<Filter>),
    /// Either side matches.
    Or(Box<Filter>, Box<Filter>),
    /// The inner filter does not match.
    Not(Box<Filter>),
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Word(String),
    Str(String),
    Open,
    Close,
}

fn tokenize(input: &str) -> Result<Vec<Token>, FilterError> {
    let chars: Vec<char> = input.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            c if c.is_whitespace() => i += 1,
            '(' => {
                tokens.push(Token::Open);
                i += 1;
            }
            ')' => {
                tokens.push(Token::Close);
                i += 1;
            }
            '"' => {
                let start = i;
                i += 1;
                loop {
                    match chars.get(i) {
                        None => return err("unterminated string in filter"),
                        Some('\\') => i += 2,
                        Some('"') => {
                            i += 1;
                            break;
                        }
                        Some(_) => i += 1,
                    }
                }
                let raw: String = chars[start..i.min(chars.len())].iter().collect();
                let Ok(text) = serde_json::from_str::<String>(&raw) else {
                    return err("invalid string literal in filter");
                };
                tokens.push(Token::Str(text));
            }
            '[' | ']' => return err("valuePath filters are not supported"),
            _ => {
                let start = i;
                while i < chars.len()
                    && !chars[i].is_whitespace()
                    && !matches!(chars[i], '(' | ')' | '"' | '[' | ']')
                {
                    i += 1;
                }
                tokens.push(Token::Word(chars[start..i].iter().collect()));
            }
        }
    }
    Ok(tokens)
}

fn parse_path(word: &str) -> Result<AttrPath, FilterError> {
    // A schema URI prefix ends at the last ':'.
    let rest = word.rsplit_once(':').map_or(word, |(_, rest)| rest);
    let valid = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '$' || c == '-' || c == '_')
    };
    let (name, sub) = match rest.split_once('.') {
        Some((name, sub)) => (name, Some(sub)),
        None => (rest, None),
    };
    if !valid(name) || sub.is_some_and(|s| !valid(s)) {
        return err(format!("invalid attribute path {word:?}"));
    }
    Ok(AttrPath {
        name: name.to_ascii_lowercase(),
        sub: sub.map(str::to_ascii_lowercase),
    })
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.pos).cloned();
        self.pos += 1;
        token
    }

    fn peek_keyword(&self, keyword: &str) -> bool {
        matches!(self.peek(), Some(Token::Word(w)) if w.eq_ignore_ascii_case(keyword))
    }

    fn or(&mut self) -> Result<Filter, FilterError> {
        let mut left = self.and()?;
        while self.peek_keyword("or") {
            self.pos += 1;
            left = Filter::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Filter, FilterError> {
        let mut left = self.atom()?;
        while self.peek_keyword("and") {
            self.pos += 1;
            left = Filter::And(Box::new(left), Box::new(self.atom()?));
        }
        Ok(left)
    }

    fn atom(&mut self) -> Result<Filter, FilterError> {
        match self.next() {
            Some(Token::Open) => {
                let inner = self.or()?;
                match self.next() {
                    Some(Token::Close) => Ok(inner),
                    _ => err("missing closing parenthesis in filter"),
                }
            }
            Some(Token::Word(word)) if word.eq_ignore_ascii_case("not") => {
                if !matches!(self.next(), Some(Token::Open)) {
                    return err("'not' must be followed by a parenthesis");
                }
                let inner = self.or()?;
                match self.next() {
                    Some(Token::Close) => Ok(Filter::Not(Box::new(inner))),
                    _ => err("missing closing parenthesis in filter"),
                }
            }
            Some(Token::Word(word)) => {
                let path = parse_path(&word)?;
                let Some(Token::Word(op)) = self.next() else {
                    return err("expected an operator after the attribute");
                };
                if op.eq_ignore_ascii_case("pr") {
                    return Ok(Filter::Present(path));
                }
                let Some(op) = Op::parse(&op) else {
                    return err(format!("unknown operator {op:?}"));
                };
                let literal = match self.next() {
                    Some(Token::Str(s)) => Literal::Str(s),
                    Some(Token::Word(w)) => match w.as_str() {
                        "true" => Literal::Bool(true),
                        "false" => Literal::Bool(false),
                        "null" => Literal::Null,
                        _ => match w.parse::<serde_json::Number>() {
                            Ok(n) => Literal::Num(n),
                            Err(_) => return err(format!("invalid value {w:?}")),
                        },
                    },
                    _ => return err("expected a value after the operator"),
                };
                Ok(Filter::Cmp(path, op, literal))
            }
            _ => err("expected an attribute expression"),
        }
    }
}

impl Filter {
    /// Parses a filter expression.
    ///
    /// # Errors
    ///
    /// Returns why the expression is not a valid filter.
    pub fn parse(input: &str) -> Result<Self, FilterError> {
        let mut parser = Parser {
            tokens: tokenize(input)?,
            pos: 0,
        };
        if parser.tokens.is_empty() {
            return err("the filter is empty");
        }
        let filter = parser.or()?;
        if parser.pos < parser.tokens.len() {
            return err("unexpected text after the filter");
        }
        Ok(filter)
    }

    /// Evaluates the filter against a JSON object. Attribute names are looked
    /// up case-insensitively and strings compare case-insensitively.
    #[must_use]
    pub fn matches(&self, value: &Value) -> bool {
        match self {
            Self::Cmp(path, op, literal) => {
                lookup(value, path).is_some_and(|found| compare_json(found, *op, literal))
            }
            Self::Present(path) => lookup(value, path).is_some_and(|found| match found {
                Value::Null => false,
                Value::String(s) => !s.is_empty(),
                Value::Array(a) => !a.is_empty(),
                _ => true,
            }),
            Self::And(a, b) => a.matches(value) && b.matches(value),
            Self::Or(a, b) => a.matches(value) || b.matches(value),
            Self::Not(inner) => !inner.matches(value),
        }
    }
}

fn get_ci<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value
        .as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn lookup<'a>(value: &'a Value, path: &AttrPath) -> Option<&'a Value> {
    let found = get_ci(value, &path.name)?;
    match &path.sub {
        Some(sub) => get_ci(found, sub),
        None => Some(found),
    }
}

fn compare_json(found: &Value, op: Op, literal: &Literal) -> bool {
    use std::cmp::Ordering;
    let ordering = match (found, literal) {
        (Value::String(a), Literal::Str(b)) => Some(a.to_lowercase().cmp(&b.to_lowercase())),
        (Value::Bool(a), Literal::Bool(b)) => Some(a.cmp(b)),
        (Value::Number(a), Literal::Num(b)) => a.as_f64().partial_cmp(&b.as_f64()),
        (Value::Null, Literal::Null) => Some(Ordering::Equal),
        _ => None,
    };
    match op {
        Op::Eq => ordering == Some(Ordering::Equal),
        Op::Ne => ordering != Some(Ordering::Equal),
        Op::Gt => ordering == Some(Ordering::Greater),
        Op::Ge => matches!(ordering, Some(Ordering::Greater | Ordering::Equal)),
        Op::Lt => ordering == Some(Ordering::Less),
        Op::Le => matches!(ordering, Some(Ordering::Less | Ordering::Equal)),
        Op::Co | Op::Sw | Op::Ew => match (found, literal) {
            (Value::String(a), Literal::Str(b)) => {
                let (a, b) = (a.to_lowercase(), b.to_lowercase());
                match op {
                    Op::Co => a.contains(&b),
                    Op::Sw => a.starts_with(&b),
                    _ => a.ends_with(&b),
                }
            }
            _ => false,
        },
    }
}

/// The type of a filterable database column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnKind {
    /// Text that compares case-insensitively (`caseExact` false).
    Text,
    /// Text that compares exactly (`caseExact` true).
    ExactText,
    /// A boolean.
    Bool,
    /// A timestamp, compared against an ISO 8601 literal.
    Time,
}

/// A filterable column: a trusted SQL expression and its kind.
#[derive(Debug, Clone, Copy)]
pub struct Column {
    /// The SQL expression. Always a constant of this crate, never user input.
    pub sql: &'static str,
    /// What the column holds.
    pub kind: ColumnKind,
}

fn like_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Appends the SQL condition for `filter` to `builder`. `resolve` maps an
/// attribute path to its column, or `None` for attributes that cannot be
/// filtered on.
///
/// # Errors
///
/// Returns an error for unknown attributes and type or operator mismatches.
pub fn push_sql<'a>(
    filter: &Filter,
    resolve: &dyn Fn(&AttrPath) -> Option<Column>,
    builder: &mut QueryBuilder<'a, Postgres>,
) -> Result<(), FilterError> {
    match filter {
        Filter::And(a, b) | Filter::Or(a, b) => {
            builder.push("(");
            push_sql(a, resolve, builder)?;
            builder.push(if matches!(filter, Filter::And(..)) {
                ") AND ("
            } else {
                ") OR ("
            });
            push_sql(b, resolve, builder)?;
            builder.push(")");
        }
        Filter::Not(inner) => {
            builder.push("NOT (");
            push_sql(inner, resolve, builder)?;
            builder.push(")");
        }
        Filter::Present(path) => {
            let column = resolve_column(resolve, path)?;
            builder.push(column.sql).push(" IS NOT NULL");
            if matches!(column.kind, ColumnKind::Text | ColumnKind::ExactText) {
                builder.push(" AND ").push(column.sql).push(" <> ''");
            }
        }
        Filter::Cmp(path, op, literal) => {
            let column = resolve_column(resolve, path)?;
            push_cmp(column, *op, literal, builder)?;
        }
    }
    Ok(())
}

fn resolve_column(
    resolve: &dyn Fn(&AttrPath) -> Option<Column>,
    path: &AttrPath,
) -> Result<Column, FilterError> {
    resolve(path).map_or_else(
        || {
            err(format!(
                "cannot filter on {}{}",
                path.name,
                path.sub
                    .as_ref()
                    .map_or_else(String::new, |s| format!(".{s}"))
            ))
        },
        Ok,
    )
}

fn push_cmp(
    column: Column,
    op: Op,
    literal: &Literal,
    builder: &mut QueryBuilder<'_, Postgres>,
) -> Result<(), FilterError> {
    if matches!(literal, Literal::Null) {
        return match op {
            Op::Eq => {
                builder.push(column.sql).push(" IS NULL");
                Ok(())
            }
            Op::Ne => {
                builder.push(column.sql).push(" IS NOT NULL");
                Ok(())
            }
            _ => err("null only works with eq and ne"),
        };
    }
    match (column.kind, literal) {
        (ColumnKind::Bool, Literal::Bool(value)) => {
            let sql_op = match op {
                Op::Eq => "=",
                Op::Ne => "<>",
                _ => return err("only eq and ne work on boolean attributes"),
            };
            builder.push(column.sql).push(" ").push(sql_op).push(" ");
            builder.push_bind(*value);
        }
        (ColumnKind::Time, Literal::Str(value)) => {
            let sql_op = ordering_op(op)?;
            builder.push(column.sql).push(" ").push(sql_op).push(" ");
            builder.push_bind(parse_time(value)?);
            builder.push("::timestamptz");
        }
        (ColumnKind::Text | ColumnKind::ExactText, Literal::Str(value)) => {
            let exact = column.kind == ColumnKind::ExactText;
            let expr = if exact {
                column.sql.to_owned()
            } else {
                format!("lower({})", column.sql)
            };
            let value = if exact {
                value.clone()
            } else {
                value.to_lowercase()
            };
            match op {
                Op::Co | Op::Sw | Op::Ew => {
                    let escaped = like_escape(&value);
                    let pattern = match op {
                        Op::Co => format!("%{escaped}%"),
                        Op::Sw => format!("{escaped}%"),
                        _ => format!("%{escaped}"),
                    };
                    builder.push(expr).push(" LIKE ").push_bind(pattern);
                    builder.push(" ESCAPE '\\'");
                }
                _ => {
                    builder
                        .push(expr)
                        .push(" ")
                        .push(ordering_op(op)?)
                        .push(" ");
                    builder.push_bind(value);
                }
            }
        }
        _ => return err("the value does not fit the attribute type"),
    }
    Ok(())
}

fn ordering_op(op: Op) -> Result<&'static str, FilterError> {
    Ok(match op {
        Op::Eq => "=",
        Op::Ne => "<>",
        Op::Gt => ">",
        Op::Ge => ">=",
        Op::Lt => "<",
        Op::Le => "<=",
        _ => return err("this operator does not fit the attribute type"),
    })
}

/// Checks the shape of a timestamp literal; Postgres does the real conversion
/// through a cast on the bound text.
fn parse_time(value: &str) -> Result<String, FilterError> {
    let ok = value.len() >= 10
        && value.as_bytes()[..4].iter().all(u8::is_ascii_digit)
        && value.as_bytes()[4] == b'-';
    if ok {
        Ok(value.to_owned())
    } else {
        err("invalid timestamp in filter")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn path(name: &str, sub: Option<&str>) -> AttrPath {
        AttrPath {
            name: name.into(),
            sub: sub.map(Into::into),
        }
    }

    #[test]
    fn parses_a_simple_comparison() {
        assert_eq!(
            Filter::parse(r#"externalId eq "abc-123""#).unwrap(),
            Filter::Cmp(
                path("externalid", None),
                Op::Eq,
                Literal::Str("abc-123".into())
            )
        );
    }

    #[test]
    fn operators_and_keywords_are_case_insensitive() {
        let f = Filter::parse(r#"UserName EQ "x" AND Active EQ true"#).unwrap();
        assert!(matches!(f, Filter::And(..)));
    }

    #[test]
    fn and_binds_tighter_than_or() {
        let f = Filter::parse(r#"a eq "1" or b eq "2" and c eq "3""#).unwrap();
        let Filter::Or(_, right) = f else {
            panic!("expected or at the top");
        };
        assert!(matches!(*right, Filter::And(..)));
    }

    #[test]
    fn parentheses_and_not() {
        let f = Filter::parse(r#"not (userName sw "a" or userName ew "b")"#).unwrap();
        let Filter::Not(inner) = f else {
            panic!("expected not");
        };
        assert!(matches!(*inner, Filter::Or(..)));
        assert!(Filter::parse(r#"(a eq "1" and (b eq "2" or c pr))"#).is_ok());
    }

    #[test]
    fn present_and_sub_attributes_and_schema_prefix() {
        assert_eq!(
            Filter::parse("name.givenName pr").unwrap(),
            Filter::Present(path("name", Some("givenname")))
        );
        assert_eq!(
            Filter::parse(r#"urn:ietf:params:scim:schemas:core:2.0:User:userName eq "a""#).unwrap(),
            Filter::Cmp(path("username", None), Op::Eq, Literal::Str("a".into()))
        );
    }

    #[test]
    fn literals() {
        assert_eq!(
            Filter::parse("a eq null").unwrap(),
            Filter::Cmp(path("a", None), Op::Eq, Literal::Null)
        );
        assert_eq!(
            Filter::parse("a ge 3").unwrap(),
            Filter::Cmp(path("a", None), Op::Ge, Literal::Num(3.into()))
        );
        assert_eq!(
            Filter::parse(r#"a eq "q\"uote é""#).unwrap(),
            Filter::Cmp(
                path("a", None),
                Op::Eq,
                Literal::Str("q\"uote \u{e9}".into())
            )
        );
    }

    #[test]
    fn rejects_malformed_filters() {
        for bad in [
            "",
            "userName",
            "userName eq",
            r#"userName xx "a""#,
            r#"userName eq "a"#,
            r#"(userName eq "a""#,
            r#"userName eq "a" )"#,
            r#"userName eq "a" and"#,
            r#"emails[type eq "work"]"#,
            r#"not userName eq "a""#,
            r#"user name eq "a""#,
            "a eq bogus",
        ] {
            assert!(Filter::parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn evaluates_against_json() {
        let element = json!({"value": "a@example.org", "type": "work", "primary": true});
        let eval = |f: &str| Filter::parse(f).unwrap().matches(&element);
        assert!(eval(r#"type eq "WORK""#));
        assert!(eval(r#"value co "@example""#));
        assert!(eval(r#"value sw "a@" and primary eq true"#));
        assert!(eval(r#"not (type eq "home")"#));
        assert!(eval("value pr"));
        assert!(!eval("display pr"));
        assert!(!eval(r#"type ne "work""#));
        assert!(!eval(r#"value ew "@home.org""#));
        assert!(eval(r#"type eq "home" or primary eq true"#));
    }

    fn resolve(p: &AttrPath) -> Option<Column> {
        Some(match (p.name.as_str(), p.sub.as_deref()) {
            ("username", None) => Column {
                sql: "user_name",
                kind: ColumnKind::Text,
            },
            ("externalid", None) => Column {
                sql: "external_id",
                kind: ColumnKind::ExactText,
            },
            ("active", None) => Column {
                sql: "active",
                kind: ColumnKind::Bool,
            },
            _ => return None,
        })
    }

    fn sql(filter: &str) -> Result<String, FilterError> {
        let mut builder = QueryBuilder::<Postgres>::new("");
        push_sql(&Filter::parse(filter).unwrap(), &resolve, &mut builder)?;
        Ok(builder.sql().to_string())
    }

    #[test]
    fn translates_to_parameterised_sql() {
        assert_eq!(
            sql(r#"userName eq "Bob""#).unwrap(),
            "lower(user_name) = $1"
        );
        assert_eq!(sql(r#"externalId eq "X""#).unwrap(), "external_id = $1");
        assert_eq!(
            sql(r#"userName co "b" and active eq true"#).unwrap(),
            "(lower(user_name) LIKE $1 ESCAPE '\\') AND (active = $2)"
        );
        assert_eq!(
            sql(r#"not (externalId sw "x")"#).unwrap(),
            "NOT (external_id LIKE $1 ESCAPE '\\')"
        );
        assert_eq!(
            sql("userName pr").unwrap(),
            "user_name IS NOT NULL AND user_name <> ''"
        );
    }

    #[test]
    fn sql_translation_rejects_unknown_attributes_and_type_mismatches() {
        assert!(sql(r#"password eq "x""#).is_err());
        assert!(sql(r#"active eq "yes""#).is_err());
        assert!(sql("active gt true").is_err());
        assert!(sql("userName gt 5").is_err());
        // Injection attempts stay data: the value is only ever a bound parameter.
        assert_eq!(
            sql(r#"userName eq "x' OR 1=1 --""#).unwrap(),
            "lower(user_name) = $1"
        );
    }

    #[test]
    fn like_patterns_escape_wildcards() {
        assert_eq!(like_escape("50%_\\"), "50\\%\\_\\\\");
    }
}
