//! Administrative quotas. Zero disables a business quota, not request size limits.
use crate::runtime_config::Versioned;
use deadpool_postgres::GenericClient;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(crate) const NAMESPACE: &str = "platform_capacity";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Capacity {
    pub groups_per_account: u32,
    pub members_per_group: u32,
    pub notification_channels: u32,
}

impl Default for Capacity {
    fn default() -> Self {
        Self {
            groups_per_account: 500,
            members_per_group: 2000,
            notification_channels: 32,
        }
    }
}

pub(crate) fn parse(value: Value) -> Result<Capacity, String> {
    serde_json::from_value(value).map_err(|_| "容量必须是 0 到 4294967295 之间的整数".into())
}

// Read inside the existing write transaction. No cross-instance refresh lag.
pub(crate) async fn read(
    client: &impl GenericClient,
) -> Result<Versioned<Capacity>, tokio_postgres::Error> {
    let row = client
        .query_opt(
            "SELECT document,revision FROM runtime_configuration WHERE namespace=$1",
            &[&NAMESPACE],
        )
        .await?;
    Ok(match row {
        Some(row) => Versioned {
            value: parse(row.get("document")).unwrap_or_else(|_| {
                tracing::warn!(event = "InvalidPlatformCapacity");
                Capacity::default()
            }),
            revision: row.get("revision"),
        },
        None => Versioned {
            value: Capacity::default(),
            revision: 0,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn quotas_require_explicit_nonnegative_integers() {
        for n in [0, 1, u32::MAX] {
            assert!(
                parse(
                    json!({"groups_per_account":n,"members_per_group":n,"notification_channels":n})
                )
                .is_ok()
            );
        }
        assert!(parse(json!({"groups_per_account":0,"members_per_group":0})).is_err());
        assert!(
            parse(json!({"groups_per_account":0,"members_per_group":-1,"notification_channels":0}))
                .is_err()
        );
    }
}
