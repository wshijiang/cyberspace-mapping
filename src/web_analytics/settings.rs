//! Runtime configuration storage for frontend-injected web analytics.
use super::config::{CspOrigins, PublicConfig, WebAnalyticsConfig};
use crate::{
    admin::UserBaseI,
    audit::{AuditContext, AuditEvent},
};
use actix_web::http::StatusCode;
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::{Arc, RwLock};

pub const NAMESPACE: &str = "web_analytics";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsInput {
    pub expected_revision: i64,
    pub document: WebAnalyticsConfig,
    #[serde(default)]
    pub change_reason: String,
}

impl SettingsInput {
    fn validate(&self) -> Result<(), SettingsError> {
        if self.expected_revision < 1
            || self.change_reason.len() > 500
            || self.change_reason.chars().any(char::is_control)
        {
            return Err(SettingsError::Invalid("配置版本或变更原因无效".into()));
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub struct AdminSettings {
    pub revision: i64,
    pub document: WebAnalyticsConfig,
}

#[derive(Debug)]
pub enum SettingsError {
    Invalid(String),
    Conflict,
    Unavailable,
}

impl SettingsError {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Invalid(_) => StatusCode::BAD_REQUEST,
            Self::Conflict => StatusCode::CONFLICT,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Invalid(message) => message,
            Self::Conflict => "配置已被其他管理员更新，请重新加载后保存",
            Self::Unavailable => "网站分析配置暂不可用，请稍后重试",
        }
    }
}

#[derive(Clone)]
pub struct WebAnalyticsState {
    pub config: WebAnalyticsConfig,
    pub public: PublicConfig,
    pub csp: CspOrigins,
}

impl WebAnalyticsState {
    pub fn from_config(config: WebAnalyticsConfig) -> Self {
        let public = config.public_config();
        let csp = config.csp_origins();
        Self {
            config,
            public,
            csp,
        }
    }
}

struct Snapshot {
    revision: i64,
    state: Arc<WebAnalyticsState>,
}

pub struct ManagedWebAnalytics {
    pool: Pool,
    active: RwLock<Snapshot>,
}

impl ManagedWebAnalytics {
    pub(crate) async fn initialize(pool: Pool) -> Result<Self, SettingsError> {
        let default_doc = WebAnalyticsConfig::default();
        let document =
            serde_json::to_value(&default_doc).map_err(|_| SettingsError::Unavailable)?;
        let mut connection = pool.get().await.map_err(|_| SettingsError::Unavailable)?;
        let tx = connection
            .transaction()
            .await
            .map_err(|_| SettingsError::Unavailable)?;
        tx.execute(
            "INSERT INTO runtime_configuration(namespace, document) VALUES($1,$2) ON CONFLICT(namespace) DO NOTHING",
            &[&NAMESPACE, &document],
        )
        .await
        .map_err(|_| SettingsError::Unavailable)?;
        tx.execute(
            "INSERT INTO runtime_configuration_revision(namespace, revision, schema_version, document, change_reason) SELECT namespace, revision, schema_version, document, 'initial default configuration' FROM runtime_configuration WHERE namespace=$1 ON CONFLICT(namespace,revision) DO NOTHING",
            &[&NAMESPACE],
        )
        .await
        .map_err(|_| SettingsError::Unavailable)?;
        let row = tx
            .query_one(
                "SELECT document,revision FROM runtime_configuration WHERE namespace=$1",
                &[&NAMESPACE],
            )
            .await
            .map_err(|_| SettingsError::Unavailable)?;
        let mut saved: WebAnalyticsConfig =
            serde_json::from_value(row.get("document")).map_err(|_| SettingsError::Unavailable)?;
        saved
            .normalize_and_validate()
            .map_err(|_| SettingsError::Unavailable)?;
        let revision: i64 = row.get("revision");
        tx.commit().await.map_err(|_| SettingsError::Unavailable)?;
        drop(connection);
        Ok(Self {
            pool,
            active: RwLock::new(Snapshot {
                revision,
                state: Arc::new(WebAnalyticsState::from_config(saved)),
            }),
        })
    }

    pub fn cached(&self) -> Arc<WebAnalyticsState> {
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .state
            .clone()
    }

    fn install(&self, revision: i64, state: Arc<WebAnalyticsState>) -> Arc<WebAnalyticsState> {
        let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
        if revision > active.revision {
            *active = Snapshot { revision, state };
        }
        active.state.clone()
    }

    pub async fn fresh(&self) -> Result<Arc<WebAnalyticsState>, SettingsError> {
        let connection = self
            .pool
            .get()
            .await
            .map_err(|_| SettingsError::Unavailable)?;
        let row = connection
            .query_one(
                "SELECT document,revision FROM runtime_configuration WHERE namespace=$1",
                &[&NAMESPACE],
            )
            .await
            .map_err(|_| SettingsError::Unavailable)?;
        let revision: i64 = row.get("revision");
        {
            let active = self.active.read().unwrap_or_else(|e| e.into_inner());
            if revision == active.revision {
                return Ok(active.state.clone());
            }
            if revision < active.revision {
                return Err(SettingsError::Unavailable);
            }
        }
        let mut saved: WebAnalyticsConfig =
            serde_json::from_value(row.get("document")).map_err(|_| SettingsError::Unavailable)?;
        saved
            .normalize_and_validate()
            .map_err(|_| SettingsError::Unavailable)?;
        Ok(self.install(revision, Arc::new(WebAnalyticsState::from_config(saved))))
    }

    pub async fn read(&self) -> Result<AdminSettings, SettingsError> {
        let connection = self
            .pool
            .get()
            .await
            .map_err(|_| SettingsError::Unavailable)?;
        let row = connection
            .query_one(
                "SELECT document,revision FROM runtime_configuration WHERE namespace=$1",
                &[&NAMESPACE],
            )
            .await
            .map_err(|_| SettingsError::Unavailable)?;
        let saved: WebAnalyticsConfig =
            serde_json::from_value(row.get("document")).map_err(|_| SettingsError::Unavailable)?;
        Ok(AdminSettings {
            revision: row.get("revision"),
            document: saved,
        })
    }

    pub async fn save(
        &self,
        mut input: SettingsInput,
        user: &UserBaseI,
        context: &AuditContext,
    ) -> Result<AdminSettings, SettingsError> {
        input.validate()?;
        input
            .document
            .normalize_and_validate()
            .map_err(SettingsError::Invalid)?;
        let expected = input.expected_revision;
        let reason = input.change_reason;
        let updated = input.document;

        let mut connection = self
            .pool
            .get()
            .await
            .map_err(|_| SettingsError::Unavailable)?;
        let tx = connection
            .transaction()
            .await
            .map_err(|_| SettingsError::Unavailable)?;
        let row = tx
            .query_one(
                "SELECT revision FROM runtime_configuration WHERE namespace=$1 FOR UPDATE",
                &[&NAMESPACE],
            )
            .await
            .map_err(|_| SettingsError::Unavailable)?;
        if row.get::<_, i64>("revision") != expected {
            return Err(SettingsError::Conflict);
        }
        let document = serde_json::to_value(&updated).map_err(|_| SettingsError::Unavailable)?;
        let row = tx
            .query_one(
                "UPDATE runtime_configuration SET document=$2, revision=revision+1, updated_at=NOW(), updated_by_user_id=$3 WHERE namespace=$1 RETURNING revision",
                &[&NAMESPACE, &document, &user.id],
            )
            .await
            .map_err(|_| SettingsError::Unavailable)?;
        let revision: i64 = row.get("revision");
        tx.execute(
            "INSERT INTO runtime_configuration_revision(namespace,revision,schema_version,document,changed_by_user_id,change_reason) VALUES($1,$2,1,$3,$4,$5)",
            &[&NAMESPACE, &revision, &document, &user.id, &reason],
        )
        .await
        .map_err(|_| SettingsError::Unavailable)?;
        let mut event = AuditEvent::user(
            "configuration",
            "config.web_analytics.update",
            "success",
            user,
        )
        .resource("configuration", NAMESPACE);
        event.response_status = Some(200);
        event.metadata = json!({
            "revision": revision,
            "provider": updated.provider,
            "track_login_page": updated.track_login_page,
        });
        crate::audit::write(&tx, context, &event)
            .await
            .map_err(|_| SettingsError::Unavailable)?;
        tx.commit().await.map_err(|_| SettingsError::Unavailable)?;

        let state = Arc::new(WebAnalyticsState::from_config(updated.clone()));
        self.install(revision, state);
        Ok(AdminSettings {
            revision,
            document: updated,
        })
    }
}
