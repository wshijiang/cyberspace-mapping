use super::{Error, Input, Kind, MAX_ENTRIES, Result, UserMode};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub(super) struct Validated {
    pub name: String,
    pub description: String,
    pub entries: Value,
    pub user_ids: Vec<i32>,
}

pub(super) fn normalize(input: &Input) -> Result<Validated> {
    let name = input.name.trim();
    let description = input.description.trim();
    if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
        return Err(Error::bad("组名称须为 1–80 个字符，不能包含控制字符"));
    }
    if description.chars().count() > 500 {
        return Err(Error::bad("组说明不能超过 500 个字符"));
    }
    if input.values.len() > MAX_ENTRIES || input.user_ids.len() > MAX_ENTRIES {
        return Err(Error::bad("每组最多 2000 条内容"));
    }
    if input.kind == Kind::User {
        if !input.values.is_empty() {
            return Err(Error::bad("用户组不能包含其他类型内容"));
        }
        let mut ids = input.user_ids.clone();
        if ids.iter().any(|id| *id <= 0) {
            return Err(Error::bad("用户 ID 无效"));
        }
        ids.sort_unstable();
        ids.dedup();
        match input.user_mode {
            Some(UserMode::All) if ids.is_empty() => {}
            Some(UserMode::Selected) if !ids.is_empty() => {}
            _ => {
                return Err(Error::bad(
                    "请选择所有用户，或至少指定一个用户；两种模式不能混用",
                ));
            }
        }
        return Ok(Validated {
            name: name.into(),
            description: description.into(),
            entries: json!([]),
            user_ids: ids,
        });
    }
    if input.user_mode.is_some() || !input.user_ids.is_empty() {
        return Err(Error::bad("该组类型不能配置用户成员"));
    }
    let entries = normalize_values(input.kind, &input.values, MAX_ENTRIES)?;
    if entries.as_array().is_none_or(Vec::is_empty) {
        return Err(Error::bad("组内容不能为空"));
    }
    Ok(Validated {
        name: name.into(),
        description: description.into(),
        entries,
        user_ids: vec![],
    })
}

pub(super) fn normalize_values(kind: Kind, values: &[String], limit: usize) -> Result<Value> {
    if values.len() > limit {
        return Err(Error::bad("合并后的内容超出数量限制"));
    }
    if kind == Kind::Port {
        return normalize_ports(values, limit);
    }
    let mut texts = BTreeSet::new();
    let mut numbers = BTreeSet::new();
    for (index, raw) in values.iter().enumerate() {
        let value = raw.trim();
        let invalid = || {
            Error::bad(format!(
                "第 {} 条内容格式无效：{}",
                index + 1,
                raw.chars().take(80).collect::<String>()
            ))
        };
        let max_length = if kind == Kind::Domain { 254 } else { 128 };
        if value.is_empty() || value.len() > max_length {
            return Err(invalid());
        }
        match kind {
            Kind::Ip => {
                let network =
                    crate::scan_control::target::parse_ip_or_cidr(value).map_err(|_| invalid())?;
                texts.insert(network.trunc().to_string());
            }
            Kind::Domain => {
                let domain = crate::dns::canonical_scan_domain(value).map_err(|_| invalid())?;
                if domain.parse::<std::net::IpAddr>().is_ok() {
                    return Err(invalid());
                }
                texts.insert(domain);
            }
            Kind::Asn => {
                let digits = value
                    .get(..2)
                    .filter(|s| s.eq_ignore_ascii_case("as"))
                    .map_or(value, |_| &value[2..]);
                if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(invalid());
                }
                let number: u32 = digits.parse().map_err(|_| invalid())?;
                if number == 0 {
                    return Err(invalid());
                }
                numbers.insert(number);
            }
            Kind::Country => {
                let code = value.to_ascii_uppercase();
                if !include_str!("country_codes.txt")
                    .split_whitespace()
                    .any(|known| known == code)
                {
                    return Err(invalid());
                }
                texts.insert(code);
            }
            _ => return Err(Error::bad("用户组应通过成员模式解析")),
        }
    }
    Ok(if kind == Kind::Asn {
        json!(numbers)
    } else {
        json!(texts)
    })
}

fn normalize_ports(values: &[String], limit: usize) -> Result<Value> {
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for value in values {
        for token in value.split(',') {
            if ranges.len() >= limit {
                return Err(Error::bad("端口区间数量超出限制"));
            }
            let mut parts = token.trim().split('-');
            let parse = |s: &str| -> Result<u16> {
                let s = s.trim();
                if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(Error::bad(format!(
                        "端口片段无效：{}",
                        token.chars().take(80).collect::<String>()
                    )));
                }
                s.parse::<u16>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| Error::bad("端口须为 1–65535"))
            };
            let start = parse(parts.next().unwrap_or_default())?;
            let end = parts.next().map(parse).transpose()?.unwrap_or(start);
            if parts.next().is_some() || start > end {
                return Err(Error::bad("端口区间格式无效或起始值大于结束值"));
            }
            ranges.push((start, end));
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && u32::from(start) <= u32::from(last.1) + 1
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    Ok(json!(
        merged
            .into_iter()
            .map(|(a, b)| if a == b {
                a.to_string()
            } else {
                format!("{a}-{b}")
            })
            .collect::<Vec<_>>()
    ))
}
