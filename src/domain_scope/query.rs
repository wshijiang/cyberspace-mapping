//! Domain asset query language, compiled to an Elasticsearch filter. Same
//! grammar as the global search: `field op value`, `AND`/`OR`/`NOT`,
//! parentheses, `IN (...)`, `EXISTS(field)`; a bare term searches domains.
//!
//! Fields: domain, domain.suffix, suffix, label, status, source, confidence, depth,
//! first_seen, last_seen, last_resolved, ip, cname, authorized, scope.
use serde_json::{Value, json};

const MAX_QUERY_LENGTH: usize = 2_048;
const MAX_DEPTH: usize = 12;
const MAX_PREDICATES: usize = 50;
const MAX_IN_VALUES: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Field {
    Domain,
    DomainSuffix,
    Suffix,
    Label,
    Status,
    Source,
    Confidence,
    Depth,
    FirstSeen,
    LastSeen,
    LastResolved,
    Ip,
    Cname,
    Authorized,
    Cdn,
    CdnProvider,
    CdnKind,
    CdnStatus,
    CdnFronting,
    Scope,
}

impl Field {
    fn parse(name: &str) -> Option<Self> {
        let name = name.trim().to_ascii_lowercase();
        let name = name.strip_prefix("domain_asset.").unwrap_or(&name);
        Some(match name {
            "domain" | "name" => Self::Domain,
            "domain.suffix" => Self::DomainSuffix,
            "suffix" | "root" => Self::Suffix,
            "label" => Self::Label,
            "status" => Self::Status,
            "source" | "sources" => Self::Source,
            "confidence" => Self::Confidence,
            "depth" => Self::Depth,
            "first_seen" => Self::FirstSeen,
            "last_seen" => Self::LastSeen,
            "last_resolved" => Self::LastResolved,
            "ip" | "address" => Self::Ip,
            "cname" => Self::Cname,
            "authorized" => Self::Authorized,
            "cdn" | "cdn.is_cdn" => Self::Cdn,
            "cdn.provider" => Self::CdnProvider,
            "cdn.kind" => Self::CdnKind,
            "cdn.status" => Self::CdnStatus,
            "cdn_fronting" | "cdn.fronting" => Self::CdnFronting,
            "scope" | "scope_id" => Self::Scope,
            _ => return None,
        })
    }

    fn es(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::DomainSuffix => "domain_reversed",
            Self::Suffix => "suffix",
            Self::Label => "labels",
            Self::Status => "status",
            Self::Source => "sources",
            Self::Confidence => "confidence",
            Self::Depth => "depth",
            Self::FirstSeen => "first_seen_at",
            Self::LastSeen => "last_seen_at",
            Self::LastResolved => "last_resolved_at",
            Self::Ip => "addresses",
            Self::Cname => "cname",
            Self::Authorized => "in_authorized_network",
            Self::Cdn => "cdn.is_cdn",
            Self::CdnProvider => "cdn.provider",
            Self::CdnKind => "cdn.kind",
            Self::CdnStatus => "cdn.status",
            Self::CdnFronting => "cdn_fronting",
            Self::Scope => "scope_id",
        }
    }

    fn ordered(self) -> bool {
        matches!(
            self,
            Self::Confidence | Self::Depth | Self::FirstSeen | Self::LastSeen | Self::LastResolved
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Op {
    Eq,
    NotEq,
    Contains,
    NotContains,
    Gt,
    Gte,
    Lt,
    Lte,
    In,
    NotIn,
    Exists,
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Word(String),
    Str(String),
    LParen,
    RParen,
    Comma,
    Op(Op),
}

#[derive(Debug, PartialEq)]
pub struct QueryError(pub String);

fn err<T>(message: impl Into<String>) -> Result<T, QueryError> {
    Err(QueryError(message.into()))
}

fn tokenize(input: &str) -> Result<Vec<Token>, QueryError> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            c if c.is_whitespace() => {}
            '(' => tokens.push(Token::LParen),
            ')' => tokens.push(Token::RParen),
            ',' => tokens.push(Token::Comma),
            '=' => tokens.push(Token::Op(Op::Eq)),
            '~' => tokens.push(Token::Op(Op::Contains)),
            '!' => match chars.next() {
                Some('=') => tokens.push(Token::Op(Op::NotEq)),
                Some('~') => tokens.push(Token::Op(Op::NotContains)),
                _ => return err("! 后必须是 = 或 ~"),
            },
            '>' | '<' => {
                let equal = chars.next_if_eq(&'=').is_some();
                tokens.push(Token::Op(match (ch, equal) {
                    ('>', true) => Op::Gte,
                    ('>', false) => Op::Gt,
                    ('<', true) => Op::Lte,
                    _ => Op::Lt,
                }));
            }
            '"' | '\'' => {
                let mut value = String::new();
                let mut closed = false;
                while let Some(current) = chars.next() {
                    if current == ch {
                        closed = true;
                        break;
                    }
                    if current == '\\' {
                        match chars.next() {
                            Some(escaped) => value.push(escaped),
                            None => return err("字符串末尾不能是转义符"),
                        }
                    } else {
                        value.push(current);
                    }
                }
                if !closed {
                    return err("字符串缺少结束引号");
                }
                tokens.push(Token::Str(value));
            }
            _ => {
                let mut word = ch.to_string();
                while let Some(next) = chars.peek().copied() {
                    if next.is_whitespace() || "(),=!~<>'\"".contains(next) {
                        break;
                    }
                    word.push(next);
                    chars.next();
                }
                tokens.push(Token::Word(word));
            }
        }
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    position: usize,
    predicates: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.position)
    }

    fn keyword(&mut self, keyword: &str) -> bool {
        if matches!(self.peek(), Some(Token::Word(word)) if word.eq_ignore_ascii_case(keyword)) {
            self.position += 1;
            return true;
        }
        false
    }

    fn eat(&mut self, token: &Token) -> bool {
        if self.peek() == Some(token) {
            self.position += 1;
            return true;
        }
        false
    }

    fn or(&mut self, depth: usize) -> Result<Value, QueryError> {
        if depth > MAX_DEPTH {
            return err("查询嵌套过深");
        }
        let mut clauses = vec![self.and(depth)?];
        while self.keyword("OR") {
            clauses.push(self.and(depth)?);
        }
        Ok(if clauses.len() == 1 {
            clauses.remove(0)
        } else {
            json!({"bool": {"should": clauses, "minimum_should_match": 1}})
        })
    }

    fn and(&mut self, depth: usize) -> Result<Value, QueryError> {
        let mut clauses = vec![self.unary(depth)?];
        while self.keyword("AND") {
            clauses.push(self.unary(depth)?);
        }
        Ok(if clauses.len() == 1 {
            clauses.remove(0)
        } else {
            json!({"bool": {"filter": clauses}})
        })
    }

    fn unary(&mut self, depth: usize) -> Result<Value, QueryError> {
        if self.keyword("NOT") {
            return Ok(json!({"bool": {"must_not": [self.unary(depth + 1)?]}}));
        }
        if self.eat(&Token::LParen) {
            let inner = self.or(depth + 1)?;
            if !self.eat(&Token::RParen) {
                return err("缺少右括号 )");
            }
            return Ok(inner);
        }
        if self.keyword("EXISTS") {
            if !self.eat(&Token::LParen) {
                return err("EXISTS 后需要左括号 (");
            }
            let field = self.field()?;
            if !self.eat(&Token::RParen) {
                return err("EXISTS 缺少右括号 )");
            }
            return self.predicate(field, Op::Exists, Vec::new());
        }
        self.comparison()
    }

    fn field(&mut self) -> Result<Field, QueryError> {
        match self.tokens.get(self.position).cloned() {
            Some(Token::Word(word)) => {
                self.position += 1;
                Field::parse(&word).ok_or_else(|| QueryError(format!("不支持字段 {word}")))
            }
            _ => err("这里需要字段名"),
        }
    }

    fn value(&mut self) -> Result<String, QueryError> {
        match self.tokens.get(self.position).cloned() {
            Some(Token::Word(value) | Token::Str(value)) => {
                self.position += 1;
                Ok(value)
            }
            _ => err("操作符后需要搜索值"),
        }
    }

    fn comparison(&mut self) -> Result<Value, QueryError> {
        let Some(Token::Word(first)) = self.peek().cloned() else {
            if let Some(Token::Str(value)) = self.peek().cloned() {
                self.position += 1;
                return self.predicate(Field::Domain, Op::Contains, vec![value]);
            }
            return err("这里需要字段名或搜索词");
        };
        // A bare word (no operator follows) searches domain names.
        let operator_follows = matches!(self.tokens.get(self.position + 1), Some(Token::Op(_)))
            || matches!(self.tokens.get(self.position + 1), Some(Token::Word(w)) if w.eq_ignore_ascii_case("IN") || w.eq_ignore_ascii_case("NOT"));
        if !operator_follows {
            self.position += 1;
            return self.predicate(Field::Domain, Op::Contains, vec![first]);
        }
        let field = self.field()?;
        let op = match self.tokens.get(self.position).cloned() {
            Some(Token::Op(op)) => {
                self.position += 1;
                op
            }
            Some(Token::Word(word)) if word.eq_ignore_ascii_case("IN") => {
                self.position += 1;
                Op::In
            }
            Some(Token::Word(word)) if word.eq_ignore_ascii_case("NOT") => {
                self.position += 1;
                if !self.keyword("IN") {
                    return err("字段后的 NOT 只能用于 NOT IN");
                }
                Op::NotIn
            }
            _ => return err("字段后缺少操作符"),
        };
        let values = if matches!(op, Op::In | Op::NotIn) {
            if !self.eat(&Token::LParen) {
                vec![self.value()?]
            } else {
                let mut values = Vec::new();
                loop {
                    values.push(self.value()?);
                    if self.eat(&Token::Comma) {
                        continue;
                    }
                    if !self.eat(&Token::RParen) {
                        return err("IN 列表缺少右括号 )");
                    }
                    break;
                }
                if values.len() > MAX_IN_VALUES {
                    return err(format!("IN 列表最多包含 {MAX_IN_VALUES} 个值"));
                }
                values
            }
        } else {
            vec![self.value()?]
        };
        self.predicate(field, op, values)
    }

    fn predicate(
        &mut self,
        field: Field,
        op: Op,
        values: Vec<String>,
    ) -> Result<Value, QueryError> {
        self.predicates += 1;
        if self.predicates > MAX_PREDICATES {
            return err(format!("查询条件不能超过 {MAX_PREDICATES} 个"));
        }
        if field == Field::DomainSuffix && !matches!(op, Op::Eq | Op::NotEq | Op::In | Op::NotIn) {
            return err("domain.suffix 支持 =、!=、IN 和 NOT IN");
        }
        let name = field.es();
        let negate = |clause: Value| json!({"bool": {"must_not": [clause]}});
        Ok(match op {
            Op::Exists => json!({"exists": {"field": name}}),
            Op::Eq => term(field, &values[0])?,
            Op::NotEq => negate(term(field, &values[0])?),
            Op::In | Op::NotIn => {
                let clauses = values
                    .iter()
                    .map(|value| term(field, value))
                    .collect::<Result<Vec<_>, _>>()?;
                let any = json!({"bool": {"should": clauses, "minimum_should_match": 1}});
                if op == Op::In { any } else { negate(any) }
            }
            Op::Contains | Op::NotContains => {
                if !matches!(field, Field::Domain | Field::Cname | Field::Suffix) {
                    return err("~ 只能用于 domain、cname、suffix");
                }
                let value = values[0].trim().to_ascii_lowercase();
                if value.is_empty() {
                    return err("搜索值不能为空");
                }
                let clause = json!({"wildcard": {name: {"value": format!("*{}*", escape_wildcard(&value))}}});
                if op == Op::Contains {
                    clause
                } else {
                    negate(clause)
                }
            }
            Op::Gt | Op::Gte | Op::Lt | Op::Lte => {
                if !field.ordered() {
                    return err("比较操作符只能用于 confidence、depth 与时间字段");
                }
                let key = match op {
                    Op::Gt => "gt",
                    Op::Gte => "gte",
                    Op::Lt => "lt",
                    _ => "lte",
                };
                json!({"range": {name: {key: range_value(field, &values[0])?}}})
            }
        })
    }
}

fn escape_wildcard(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('*', "\\*")
        .replace('?', "\\?")
}

fn range_value(field: Field, value: &str) -> Result<Value, QueryError> {
    let value = value.trim();
    match field {
        Field::Confidence | Field::Depth => value
            .parse::<i64>()
            .map(Value::from)
            .map_err(|_| QueryError(format!("{value} 不是整数"))),
        _ => {
            let relative = value
                .strip_prefix("now")
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'));
            let absolute = chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d").is_ok()
                || chrono::DateTime::parse_from_rfc3339(value).is_ok();
            if relative || absolute {
                Ok(Value::from(value))
            } else {
                err(format!("{value} 不是有效时间（例如 2026-12-01 或 now-7d）"))
            }
        }
    }
}

fn term(field: Field, raw: &str) -> Result<Value, QueryError> {
    let value = raw.trim();
    if value.is_empty() {
        return err("搜索值不能为空");
    }
    Ok(match field {
        Field::Domain => {
            let lower = value.to_ascii_lowercase();
            if let Some(suffix) = lower.strip_prefix("*.") {
                json!({"prefix": {"domain_reversed": crate::elasticsearch::reversed_domain(suffix)}})
            } else if lower.contains('*') || lower.contains('?') {
                json!({"wildcard": {"domain": {"value": lower}}})
            } else {
                json!({"term": {"domain": lower}})
            }
        }
        Field::DomainSuffix => {
            let domain = crate::dns::canonical_domain(value)
                .map_err(|_| QueryError("domain.suffix 必须是有效域名".into()))?;
            json!({"prefix": {"domain_reversed": crate::elasticsearch::reversed_domain(&domain)}})
        }
        Field::Ip => {
            let valid =
                value.parse::<std::net::IpAddr>().is_ok() || value.parse::<ipnet::IpNet>().is_ok();
            if !valid {
                return err(format!("{value} 不是有效 IP 或网段"));
            }
            json!({"term": {"addresses": value}})
        }
        Field::Authorized => match value.to_ascii_lowercase().as_str() {
            "true" | "yes" | "1" => json!({"term": {"in_authorized_network": true}}),
            "false" | "no" | "0" => json!({"term": {"in_authorized_network": false}}),
            _ => return err("authorized 只能是 true 或 false"),
        },
        Field::Cdn => match value.to_ascii_lowercase().as_str() {
            "true" | "yes" | "1" => json!({"term": {"cdn.is_cdn": true}}),
            "false" | "no" | "0" => json!({"term": {"cdn.is_cdn": false}}),
            _ => return err("cdn 只能是 true 或 false"),
        },
        Field::Confidence
        | Field::Depth
        | Field::FirstSeen
        | Field::LastSeen
        | Field::LastResolved => {
            json!({"term": {field.es(): range_value(field, value)?}})
        }
        _ => json!({"term": {field.es(): value.to_ascii_lowercase()}}),
    })
}

/// Compiles a query into an ES filter; empty input matches everything.
pub fn compile(query: &str) -> Result<Value, QueryError> {
    let query = query.trim();
    if query.is_empty() {
        return Ok(json!({"match_all": {}}));
    }
    if query.chars().count() > MAX_QUERY_LENGTH {
        return err(format!("查询内容不能超过 {MAX_QUERY_LENGTH} 个字符"));
    }
    let mut parser = Parser {
        tokens: tokenize(query)?,
        position: 0,
        predicates: 0,
    };
    let filter = parser.or(0)?;
    if parser.position != parser.tokens.len() {
        return err("条件之间需要使用 AND 或 OR");
    }
    Ok(filter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_terms_search_domains_and_empty_matches_all() {
        assert_eq!(compile("").unwrap(), json!({"match_all": {}}));
        assert_eq!(
            compile("Admin").unwrap(),
            json!({"wildcard": {"domain": {"value": "*admin*"}}})
        );
    }

    #[test]
    fn suffix_patterns_use_reversed_prefix() {
        assert_eq!(
            compile("domain = \"*.Example.com\"").unwrap(),
            json!({"prefix": {"domain_reversed": "com.example."}})
        );
        assert_eq!(
            compile("domain_asset.domain = www.example.com").unwrap(),
            json!({"term": {"domain": "www.example.com"}})
        );
        assert_eq!(
            compile("domain_asset.domain.suffix = EXAMPLE.COM.").unwrap(),
            json!({"prefix": {"domain_reversed": "com.example."}})
        );
        assert_eq!(
            compile("domain.suffix NOT IN (example.com, example.net)").unwrap(),
            json!({"bool": {"must_not": [{"bool": {"should": [
                {"prefix": {"domain_reversed": "com.example."}},
                {"prefix": {"domain_reversed": "net.example."}}
            ], "minimum_should_match": 1}}]}})
        );
        assert!(compile("domain.suffix = *.example.com").is_err());
        assert!(compile("EXISTS(domain.suffix)").is_err());
    }

    #[test]
    fn boolean_precedence_and_lists() {
        let compiled =
            compile("status = resolved AND source IN (ct_crtsh, seed) OR NOT authorized = true")
                .unwrap();
        let should = compiled["bool"]["should"].as_array().unwrap();
        assert_eq!(should.len(), 2);
        assert_eq!(
            should[0]["bool"]["filter"][0],
            json!({"term": {"status": "resolved"}})
        );
        assert_eq!(
            should[1]["bool"]["must_not"][0],
            json!({"term": {"in_authorized_network": true}})
        );
    }

    #[test]
    fn ranges_validate_types() {
        assert_eq!(
            compile("confidence >= 80").unwrap(),
            json!({"range": {"confidence": {"gte": 80}}})
        );
        assert!(compile("first_seen >= now-7d").is_ok());
        assert!(compile("first_seen >= yesterday").is_err());
        assert!(compile("status > 1").is_err());
        assert!(compile("ip = not-an-ip").is_err());
        assert_eq!(
            compile("cdn = true").unwrap(),
            json!({"term": {"cdn.is_cdn": true}})
        );
        assert_eq!(
            compile("domain_asset.cdn.provider = cloudflare").unwrap(),
            json!({"term": {"cdn.provider": "cloudflare"}})
        );
        assert_eq!(
            compile("cdn_fronting = partial").unwrap(),
            json!({"term": {"cdn_fronting": "partial"}})
        );
        assert_eq!(
            compile("cdn.status = expired").unwrap(),
            json!({"term": {"cdn.status": "expired"}})
        );
        assert!(compile("EXISTS(cname)").is_ok());
    }

    #[test]
    fn rejects_malformed_queries() {
        for bad in [
            "status =",
            "(status = resolved",
            "unknown = 1",
            "status = a status = b",
            "domain !x",
        ] {
            assert!(compile(bad).is_err(), "{bad}");
        }
    }
}
