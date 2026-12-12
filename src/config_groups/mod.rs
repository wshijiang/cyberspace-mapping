//! Account-owned configuration groups. Resolution never grants business permissions.
mod asn;
mod routes;
mod store;
mod validation;

pub use routes::configure;
pub use store::resolve;

use actix_web::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

pub const MAX_ENTRIES: usize = 2000;
pub const MAX_GROUPS: i64 = 500;
pub const MAX_SELECTION: usize = 50;
pub const MAX_RESOLVED_ENTRIES: usize = 10000;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Ip,
    Domain,
    Asn,
    Country,
    Port,
    User,
}
impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Domain => "domain",
            Self::Asn => "asn",
            Self::Country => "country",
            Self::Port => "port",
            Self::User => "user",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UserMode {
    All,
    Selected,
}
impl UserMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Selected => "selected",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub kind: Kind,
    #[serde(default)]
    pub values: Vec<String>,
    #[serde(default)]
    pub user_mode: Option<UserMode>,
    #[serde(default)]
    pub user_ids: Vec<i32>,
    pub expected_revision: Option<i64>,
}

#[derive(Debug)]
pub struct Error {
    status: StatusCode,
    code: &'static str,
    message: String,
}
impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}
impl std::error::Error for Error {}
impl Error {
    fn bad(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_group",
            message: message.into(),
        }
    }
    fn forbidden() -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "group_forbidden",
            message: "仅管理员可以配置和使用用户组".into(),
        }
    }
    fn missing() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "group_not_found",
            message: "组不存在或不可访问".into(),
        }
    }
    fn conflict() -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "group_conflict",
            message: "组已被修改，请重新加载后再操作".into(),
        }
    }
}
impl From<tokio_postgres::Error> for Error {
    fn from(error: tokio_postgres::Error) -> Self {
        if error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
            return Self {
                status: StatusCode::CONFLICT,
                code: "group_name_exists",
                message: "同类型组名称已存在".into(),
            };
        }
        tracing::error!(event="ConfigGroupDatabaseError", error=%error);
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "group_unavailable",
            message: "组服务暂时不可用".into(),
        }
    }
}
impl From<deadpool_postgres::PoolError> for Error {
    fn from(error: deadpool_postgres::PoolError) -> Self {
        tracing::error!(event="ConfigGroupPoolError", error=%error);
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "group_unavailable",
            message: "组服务暂时不可用".into(),
        }
    }
}
type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Serialize)]
pub struct Resolved {
    pub kind: Kind,
    pub values: Value,
    pub user_mode: Option<UserMode>,
    pub user_ids: Vec<i32>,
    pub groups: Vec<GroupRevision>,
}
#[derive(Debug, Serialize)]
pub struct GroupRevision {
    pub id: Uuid,
    pub revision: i64,
    pub name: String,
}

fn authorize(user: &crate::admin::UserBaseI, kind: Kind) -> Result<()> {
    if !matches!(user.role, 1..=4) || (kind == Kind::User && user.role != 1) {
        return Err(Error::forbidden());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
