use tokio_postgres::types::ToSql;

#[derive(Debug, Clone)]
pub(super) enum FilterParam {
    Text(String),
    Int(i32),
    Bool(bool),
}

impl FilterParam {
    pub(super) fn as_sql(&self) -> &(dyn ToSql + Sync) {
        match self {
            Self::Text(v) => v,
            Self::Int(v) => v,
            Self::Bool(v) => v,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Str(String),
    Bool(bool),
    LParen,
    RParen,
    LBracket,
    RBracket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attr {
    UserName,
    ExternalId,
    Id,
    Active,
    Email,
}

fn escape_like(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn tokenize(input: &str) -> Result<Vec<Token>, &'static str> {
    if input.len() > 2048 {
        return Err("SCIM filter is too long");
    }
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        match ch {
            '(' => {
                chars.next();
                tokens.push(Token::LParen);
            }
            ')' => {
                chars.next();
                tokens.push(Token::RParen);
            }
            '[' => {
                chars.next();
                tokens.push(Token::LBracket);
            }
            ']' => {
                chars.next();
                tokens.push(Token::RBracket);
            }
            '"' => {
                chars.next();
                let mut s = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            let next = chars.next().ok_or("Unterminated escape in SCIM filter")?;
                            match next {
                                '"' | '\\' | '/' => s.push(next),
                                _ => return Err("Unsupported escape sequence in SCIM filter"),
                            }
                        }
                        '"' => {
                            closed = true;
                            break;
                        }
                        c if c.is_control() => return Err("Control character in SCIM filter"),
                        _ => s.push(c),
                    }
                }
                if !closed {
                    return Err("Unterminated string in SCIM filter");
                }
                tokens.push(Token::Str(s));
            }
            _ => {
                let mut ident = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/') {
                        ident.push(c);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if ident.is_empty() {
                    return Err("Invalid character in SCIM filter");
                }
                if ident.eq_ignore_ascii_case("true") {
                    tokens.push(Token::Bool(true));
                } else if ident.eq_ignore_ascii_case("false") {
                    tokens.push(Token::Bool(false));
                } else {
                    tokens.push(Token::Ident(ident));
                }
            }
        }
    }
    Ok(tokens)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    params: Vec<FilterParam>,
    next_index: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn push_param(&mut self, param: FilterParam) -> String {
        let idx = self.next_index;
        self.next_index += 1;
        self.params.push(param);
        format!("${idx}")
    }

    fn parse_expr(&mut self, depth: usize) -> Result<String, &'static str> {
        if depth > 8 {
            return Err("SCIM filter nesting is too deep");
        }
        let mut sql = self.parse_term(depth)?;
        while let Some(Token::Ident(op)) = self.peek() {
            if op.eq_ignore_ascii_case("and") {
                self.next();
                let rhs = self.parse_term(depth)?;
                sql = format!("({sql} AND {rhs})");
            } else {
                break;
            }
        }
        Ok(sql)
    }

    fn parse_term(&mut self, depth: usize) -> Result<String, &'static str> {
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            let inner = self.parse_expr(depth + 1)?;
            if !matches!(self.next(), Some(Token::RParen)) {
                return Err("Missing closing parenthesis in SCIM filter");
            }
            return Ok(inner);
        }
        let attr_name = match self.next() {
            Some(Token::Ident(name)) => name.clone(),
            _ => return Err("Expected attribute name in SCIM filter"),
        };
        let attr = self.parse_attr(&attr_name)?;
        let op = match self.next() {
            Some(Token::Ident(op)) => op.to_ascii_lowercase(),
            _ => return Err("Expected operator in SCIM filter"),
        };
        if op == "pr" {
            return Ok(match attr {
                Attr::UserName => "u.username IS NOT NULL".to_owned(),
                Attr::ExternalId => "COALESCE(s.external_id, i.subject) IS NOT NULL".to_owned(),
                Attr::Id => "TRUE".to_owned(),
                Attr::Active => "TRUE".to_owned(),
                Attr::Email => "NULLIF(btrim(u.email), '') IS NOT NULL".to_owned(),
            });
        }
        let value = self.next().ok_or("Expected value in SCIM filter")?;
        match (attr, op.as_str(), value) {
            (Attr::UserName, "eq", Token::Str(v)) => {
                let p = self.push_param(FilterParam::Text(v.clone()));
                Ok(format!("lower(u.username) = lower({p})"))
            }
            (Attr::UserName, "sw", Token::Str(v)) => {
                let p = self.push_param(FilterParam::Text(format!("{}%", escape_like(v))));
                Ok(format!("u.username ILIKE {p} ESCAPE '\\'"))
            }
            (Attr::UserName, "co", Token::Str(v)) => {
                let p = self.push_param(FilterParam::Text(format!("%{}%", escape_like(v))));
                Ok(format!("u.username ILIKE {p} ESCAPE '\\'"))
            }
            (Attr::ExternalId, "eq", Token::Str(v)) => {
                let p = self.push_param(FilterParam::Text(v.clone()));
                Ok(format!("COALESCE(s.external_id, i.subject) = {p}"))
            }
            (Attr::ExternalId, "sw", Token::Str(v)) => {
                let p = self.push_param(FilterParam::Text(format!("{}%", escape_like(v))));
                Ok(format!(
                    "COALESCE(s.external_id, i.subject) LIKE {p} ESCAPE '\\'"
                ))
            }
            (Attr::ExternalId, "co", Token::Str(v)) => {
                let p = self.push_param(FilterParam::Text(format!("%{}%", escape_like(v))));
                Ok(format!(
                    "COALESCE(s.external_id, i.subject) LIKE {p} ESCAPE '\\'"
                ))
            }
            (Attr::Id, "eq", Token::Str(v)) => {
                if let Ok(id) = v.parse::<i32>() {
                    let p = self.push_param(FilterParam::Int(id));
                    Ok(format!("u.id = {p}"))
                } else {
                    Ok("FALSE".to_owned())
                }
            }
            (Attr::Active, "eq", Token::Bool(b)) => {
                let p = self.push_param(FilterParam::Bool(*b));
                Ok(format!("(u.disabled_at IS NULL) = {p}"))
            }
            (Attr::Active, "eq", Token::Str(v)) if v.eq_ignore_ascii_case("true") => {
                let p = self.push_param(FilterParam::Bool(true));
                Ok(format!("(u.disabled_at IS NULL) = {p}"))
            }
            (Attr::Active, "eq", Token::Str(v)) if v.eq_ignore_ascii_case("false") => {
                let p = self.push_param(FilterParam::Bool(false));
                Ok(format!("(u.disabled_at IS NULL) = {p}"))
            }
            (Attr::Email, "eq", Token::Str(v)) => {
                let p = self.push_param(FilterParam::Text(v.clone()));
                Ok(format!("lower(u.email) = lower({p})"))
            }
            (Attr::Email, "sw", Token::Str(v)) => {
                let p = self.push_param(FilterParam::Text(format!("{}%", escape_like(v))));
                Ok(format!("u.email ILIKE {p} ESCAPE '\\'"))
            }
            (Attr::Email, "co", Token::Str(v)) => {
                let p = self.push_param(FilterParam::Text(format!("%{}%", escape_like(v))));
                Ok(format!("u.email ILIKE {p} ESCAPE '\\'"))
            }
            _ => Err("Unsupported attribute, operator, or value in SCIM filter"),
        }
    }

    fn parse_attr(&mut self, name: &str) -> Result<Attr, &'static str> {
        let lower = name.to_ascii_lowercase();
        let attr = match lower.as_str() {
            "username" => Attr::UserName,
            "externalid" => Attr::ExternalId,
            "id" => Attr::Id,
            "active" => Attr::Active,
            "emails" | "emails.value" => Attr::Email,
            _ => return Err("Unsupported attribute in SCIM filter"),
        };
        if lower == "emails" && matches!(self.peek(), Some(Token::LBracket)) {
            // Accept emails[type eq "work"].value or emails[primary eq true].value
            self.next();
            let mut bracket_depth = 1usize;
            while let Some(tok) = self.next() {
                match tok {
                    Token::LBracket => bracket_depth += 1,
                    Token::RBracket => {
                        bracket_depth -= 1;
                        if bracket_depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if bracket_depth != 0 {
                return Err("Unterminated bracket in SCIM filter");
            }
            if let Some(Token::Ident(suffix)) = self.peek()
                && suffix.eq_ignore_ascii_case(".value")
            {
                self.next();
            }
        }
        Ok(attr)
    }
}

/// Parses a SCIM filter expression into a SQL predicate and ordered bind parameters.
/// `start_index` is the 1-based `$N` index for the first generated parameter.
pub(super) fn parse(
    filter: &str,
    start_index: usize,
) -> Result<(String, Vec<FilterParam>), &'static str> {
    let trimmed = filter.trim();
    if trimmed.is_empty() {
        return Ok(("TRUE".to_owned(), Vec::new()));
    }
    let tokens = tokenize(trimmed)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        params: Vec::new(),
        next_index: start_index,
    };
    let sql = parser.parse_expr(0)?;
    if parser.pos != tokens.len() {
        return Err("Unexpected trailing tokens in SCIM filter");
    }
    Ok((sql, parser.params))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_filters_with_parameters() {
        let (sql, params) = parse(r#"userName eq "alice""#, 2).unwrap();
        assert_eq!(sql, "lower(u.username) = lower($2)");
        assert_eq!(params.len(), 1);

        let (sql, params) = parse(
            r#"(externalId eq "ext-1" and emails[type eq "work"].value sw "ali") and active eq true"#,
            2,
        )
        .unwrap();
        assert!(sql.contains("COALESCE(s.external_id, i.subject) = $2"));
        assert!(sql.contains("u.email ILIKE $3 ESCAPE '\\'"));
        assert!(sql.contains("(u.disabled_at IS NULL) = $4"));
        assert_eq!(params.len(), 3);

        let (sql, params) = parse(r#"emails.value pr"#, 2).unwrap();
        assert_eq!(sql, "NULLIF(btrim(u.email), '') IS NOT NULL");
        assert!(params.is_empty());

        let (sql, params) = parse(r#"userName co "a%_b""#, 2).unwrap();
        assert_eq!(sql, "u.username ILIKE $2 ESCAPE '\\'");
        match &params[0] {
            FilterParam::Text(v) => assert_eq!(v, "%a\\%\\_b%"),
            _ => panic!("expected text param"),
        }

        let (sql, params) = parse(r#"id eq "not-a-number""#, 2).unwrap();
        assert_eq!(sql, "FALSE");
        assert!(params.is_empty());
    }

    #[test]
    fn rejects_invalid_or_unsupported_filters() {
        for expr in [
            r#"userName eq"#,
            r#"password eq "secret""#,
            r#"userName eq "alice" or userName eq "bob""#,
            r#"userName eq "unterminated"#,
            r#"(userName eq "alice""#,
            r#"userName eq "alice" extra"#,
            r#"emails[type eq "work".value eq "a@b.com""#,
        ] {
            assert!(parse(expr, 2).is_err(), "{expr}");
        }
    }
}
