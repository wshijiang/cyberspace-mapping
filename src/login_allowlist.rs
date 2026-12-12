use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::net::IpAddr;

use cidr::IpCidr;
use deadpool_postgres::{GenericClient, Pool};
use ipnet::{IpNet, Ipv4Net};
use serde::Deserialize;
use uuid::Uuid;

use crate::client_ip::normalize_ip;

pub const MAX_LOGIN_ALLOWLIST_ENTRIES: usize = 64;

fn canonical_cidr(network: &IpCidr) -> String {
    format!("{}/{}", network.first_address(), network.network_length())
}

#[derive(Debug, PartialEq, Eq)]
pub struct LoginAllowlistValidationError(String);

impl fmt::Display for LoginAllowlistValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for LoginAllowlistValidationError {}

pub fn normalize_login_allowlist(
    entries: &[String],
) -> Result<Vec<IpCidr>, LoginAllowlistValidationError> {
    normalize_entries(entries, MAX_LOGIN_ALLOWLIST_ENTRIES)
}

fn normalize_entries(
    entries: &[String],
    limit: usize,
) -> Result<Vec<IpCidr>, LoginAllowlistValidationError> {
    let entries = entries
        .iter()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    if entries.len() > limit {
        return Err(LoginAllowlistValidationError(format!(
            "登录白名单最多允许 {limit} 条地址"
        )));
    }

    let mut normalized = BTreeMap::new();
    for value in entries {
        let network = if let Ok(address) = value.parse::<IpAddr>() {
            IpCidr::from(normalize_ip(address))
        } else {
            let network = value.parse::<IpNet>().map_err(|_| {
                LoginAllowlistValidationError(format!("无效的 IP 地址或 CIDR：{value}"))
            })?;
            let network = match network {
                IpNet::V6(network) if network.prefix_len() >= 96 => network
                    .addr()
                    .to_ipv4_mapped()
                    .and_then(|address| {
                        Ipv4Net::new(address, network.prefix_len() - 96)
                            .ok()
                            .map(IpNet::V4)
                    })
                    .unwrap_or(IpNet::V6(network)),
                network => network,
            };
            network.trunc().to_string().parse::<IpCidr>().map_err(|_| {
                LoginAllowlistValidationError(format!("无效的 IP 地址或 CIDR：{value}"))
            })?
        };
        normalized.insert(canonical_cidr(&network), network);
    }

    Ok(normalized.into_values().collect())
}

pub fn login_ip_is_allowed(allowlist: &[IpCidr], source_ip: Option<IpAddr>) -> bool {
    if allowlist.is_empty() {
        return true;
    }
    let Some(source_ip) = source_ip.map(normalize_ip) else {
        return false;
    };
    allowlist.iter().any(|network| network.contains(&source_ip))
}

pub fn display_login_allowlist(allowlist: &[IpCidr]) -> Vec<String> {
    allowlist.iter().map(canonical_cidr).collect()
}

pub const MAX_LOGIN_IP_GROUPS: usize = 50;
pub const MAX_EFFECTIVE_ENTRIES: usize = 10000;

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct IpGroup {
    pub id: Uuid,
    pub name: String,
    pub values: Vec<String>,
}
pub(crate) struct LoginIpPolicy {
    pub entries: Vec<IpCidr>,
    pub group_ids: Vec<Uuid>,
    pub groups: Vec<IpGroup>,
}
impl LoginIpPolicy {
    pub fn effective(&self) -> Result<Vec<IpCidr>, LoginAllowlistValidationError> {
        if self.group_ids.len() > MAX_LOGIN_IP_GROUPS {
            return Err(LoginAllowlistValidationError(
                "登录白名单最多允许 50 个 IP 组".into(),
            ));
        }
        let ids: std::collections::BTreeSet<_> = self.group_ids.iter().collect();
        let found: std::collections::BTreeSet<_> =
            self.groups.iter().map(|group| &group.id).collect();
        if ids != found || self.groups.iter().any(|group| group.values.is_empty()) {
            return Err(LoginAllowlistValidationError(
                "登录白名单 IP 组不存在、不可访问或为空，请移除失效引用".into(),
            ));
        }
        let mut values = display_login_allowlist(&self.entries);
        for group in &self.groups {
            if values.len().saturating_add(group.values.len()) > MAX_EFFECTIVE_ENTRIES {
                return Err(LoginAllowlistValidationError(
                    "登录白名单合并前最多允许 10000 条地址".into(),
                ));
            }
            values.extend(group.values.iter().cloned());
        }
        normalize_entries(&values, MAX_EFFECTIVE_ENTRIES)
    }
    pub fn response(&self, source_ip: Option<IpAddr>) -> serde_json::Value {
        serde_json::json!({"success":true,"data":{
            "enabled": !self.entries.is_empty() || !self.group_ids.is_empty(),
            "entries":display_login_allowlist(&self.entries),"groupIds":self.group_ids,
            "groups":self.group_ids.iter().map(|id| {
                let group=self.groups.iter().find(|group| group.id==*id);
                serde_json::json!({"id":id,"name":group.map(|group|group.name.as_str()).unwrap_or(""),"available":group.is_some_and(|group|!group.values.is_empty()),"item_count":group.map(|group|group.values.len()).unwrap_or(0)})
            }).collect::<Vec<_>>(),
            "valid":self.effective().is_ok(),"currentIp":crate::client_ip::display_ip(source_ip)
        },"limits":{"maximumEntries":MAX_LOGIN_ALLOWLIST_ENTRIES,"maximumGroups":MAX_LOGIN_IP_GROUPS,"maximumEffectiveEntries":MAX_EFFECTIVE_ENTRIES}})
    }
}

// One statement gives login and TOTP a consistent snapshot of direct entries,
// references and group contents. Invalid/missing references never mean unrestricted.
pub(crate) async fn read_policy<C: GenericClient + Sync>(
    client: &C,
    user_id: i32,
    include_disabled: bool,
) -> Result<Option<LoginIpPolicy>, Box<dyn Error>> {
    let row = client.query_opt(
        "SELECT u.login_ip_allowlist,u.login_ip_group_ids, \
         (SELECT COALESCE(jsonb_agg(jsonb_build_object('id',g.id,'name',g.name,'values',g.entries)), '[]'::jsonb) \
          FROM user_config_group g WHERE g.id=ANY(u.login_ip_group_ids) AND g.owner_id=u.id AND g.kind='ip') AS groups \
         FROM users u WHERE u.id=$1 AND u.deleted_at IS NULL AND ($2 OR u.disabled_at IS NULL)",
        &[&user_id,&include_disabled]).await?;
    row.map(|row| {
        Ok(LoginIpPolicy {
            entries: row.get("login_ip_allowlist"),
            group_ids: row.get("login_ip_group_ids"),
            groups: serde_json::from_value(row.get("groups"))?,
        })
    })
    .transpose()
}

pub(crate) async fn groups_for_save<C: GenericClient + Sync>(
    client: &C,
    user_id: i32,
    ids: &[Uuid],
) -> Result<Vec<IpGroup>, Box<dyn Error>> {
    let rows=client.query("SELECT id,name,entries FROM user_config_group WHERE id=ANY($1) AND owner_id=$2 AND kind='ip' ORDER BY id FOR SHARE", &[&ids,&user_id]).await?;
    rows.into_iter()
        .map(|row| {
            Ok(IpGroup {
                id: row.get("id"),
                name: row.get("name"),
                values: serde_json::from_value(row.get("entries"))?,
            })
        })
        .collect()
}

pub async fn load_login_allowlist(
    pool: &Pool,
    user_id: i32,
) -> Result<Vec<IpCidr>, Box<dyn Error>> {
    let client = pool.get().await?;
    let policy = read_policy(&client, user_id, false)
        .await?
        .ok_or("用户不存在、已禁用或已删除")?;
    Ok(policy.effective()?)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{login_ip_is_allowed, normalize_login_allowlist};

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn normalizes_bare_addresses_host_bits_duplicates_and_order() {
        let allowlist = normalize_login_allowlist(&strings(&[
            "2001:db8::1234/64",
            "192.0.2.15",
            "192.0.2.123/24",
            "192.0.2.15/32",
        ]))
        .unwrap();
        let values = super::display_login_allowlist(&allowlist);
        assert_eq!(values, ["192.0.2.0/24", "192.0.2.15/32", "2001:db8::/64"]);
    }

    #[test]
    fn matches_ipv4_ipv6_private_and_loopback_only_when_explicit() {
        let allowlist =
            normalize_login_allowlist(&strings(&["10.0.0.0/8", "127.0.0.1", "2001:db8::/32"]))
                .unwrap();
        for value in ["10.4.5.6", "127.0.0.1", "2001:db8::42"] {
            assert!(login_ip_is_allowed(
                &allowlist,
                Some(value.parse::<IpAddr>().unwrap())
            ));
        }
        for value in ["192.168.1.1", "127.0.0.2", "::1", "2001:db9::1"] {
            assert!(!login_ip_is_allowed(
                &allowlist,
                Some(value.parse::<IpAddr>().unwrap())
            ));
        }
    }

    #[test]
    fn empty_allowlist_allows_unknown_source_but_configured_list_fails_closed() {
        assert!(login_ip_is_allowed(&[], None));
        let allowlist = normalize_login_allowlist(&strings(&["192.0.2.0/24"])).unwrap();
        assert!(!login_ip_is_allowed(&allowlist, None));
    }

    #[test]
    fn normalizes_ipv4_mapped_bare_address() {
        let allowlist =
            normalize_login_allowlist(&strings(&["::ffff:192.0.2.8", "::ffff:192.0.2.1/120"]))
                .unwrap();
        assert_eq!(
            super::display_login_allowlist(&allowlist),
            ["192.0.2.0/24", "192.0.2.8/32"]
        );
        assert!(login_ip_is_allowed(
            &allowlist,
            Some("::ffff:192.0.2.8".parse().unwrap())
        ));
    }

    #[test]
    fn rejects_invalid_entries_and_excessive_input() {
        assert!(normalize_login_allowlist(&strings(&["not-an-address"])).is_err());
        let excessive = (0..65).map(|index| format!("192.0.2.{index}"));
        assert!(normalize_login_allowlist(&excessive.collect::<Vec<_>>()).is_err());
    }

    #[test]
    fn database_schema_adds_bounded_cidr_allowlist() {
        let schema = include_str!("../source/database/init.sql");
        assert!(schema.contains("login_ip_allowlist CIDR[] NOT NULL"));
        assert!(schema.contains("users_login_ip_allowlist_size_check"));
        assert!(schema.contains("cardinality(login_ip_allowlist) <= 64"));
    }
}

#[cfg(test)]
mod groups_tests;
