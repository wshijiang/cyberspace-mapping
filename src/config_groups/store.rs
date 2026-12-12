use super::{
    Error, GroupRevision, Input, Kind, MAX_RESOLVED_ENTRIES, MAX_SELECTION, Resolved, Result,
    UserMode, authorize, validation,
};
use crate::{
    admin::UserBaseI,
    audit::{AuditContext, AuditEvent},
};
use deadpool_postgres::{GenericClient, Pool};
use serde_json::{Value, json};
use tokio_postgres::Row;
use uuid::Uuid;

fn row_kind(row: &Row) -> Result<Kind> {
    serde_json::from_value(json!(row.get::<_, String>("kind")))
        .map_err(|_| Error::bad("组类型无效"))
}

pub(super) async fn owned<C: GenericClient + Sync>(
    client: &C,
    user: &UserBaseI,
    id: Uuid,
    lock: bool,
) -> Result<Row> {
    let sql = format!(
        "SELECT * FROM user_config_group WHERE id=$1 AND owner_id=$2 AND (kind<>'user' OR $3=1){}",
        if lock { " FOR UPDATE" } else { "" }
    );
    let row = client
        .query_opt(&sql, &[&id, &user.id, &user.role])
        .await?
        .ok_or_else(Error::missing)?;
    authorize(user, row_kind(&row)?)?;
    Ok(row)
}

pub(super) async fn list(
    pool: &Pool,
    user: &UserBaseI,
    kind: Option<Kind>,
    search: &str,
    limit: i64,
    offset: i64,
    preview_limit: i32,
) -> Result<Value> {
    authorize(user, kind.unwrap_or(Kind::Ip))?;
    if !(1..=50).contains(&preview_limit) {
        return Err(Error::bad("分页或搜索参数超出限制"));
    }
    let client = pool.get().await?;
    let kind = kind.map(Kind::as_str);
    let rows = client.query(
        "SELECT g.id,g.kind,g.name,g.description,g.user_mode,g.revision,g.created_at,g.updated_at, \
         COALESCE((SELECT jsonb_agg(g.entries->p.i ORDER BY p.i) FROM generate_series(0,LEAST(jsonb_array_length(g.entries),$7::INT)-1) AS p(i)), '[]'::JSONB) AS preview, \
         CASE WHEN g.kind='user' THEN (SELECT COUNT(*) FROM user_config_group_member m WHERE m.group_id=g.id) \
              ELSE jsonb_array_length(g.entries)::BIGINT END AS item_count \
         FROM user_config_group g WHERE g.owner_id=$1 AND (g.kind<>'user' OR $2=1) \
         AND ($3::TEXT IS NULL OR g.kind=$3) AND strpos(lower(g.name),lower($4))>0 \
         ORDER BY g.created_at DESC,g.id DESC LIMIT $5 OFFSET $6",
        &[&user.id,&user.role,&kind,&search,&(limit+1),&offset,&preview_limit],
    ).await?;
    let has_more = rows.len() > limit as usize;
    let items: Vec<_> = rows.iter().take(limit as usize).map(|row| {
        let preview: Value = row.get("preview");
        let preview: Vec<_> = preview.as_array().into_iter().flatten().filter(|v| !v.is_null()).cloned().collect();
        json!({"id":row.get::<_,Uuid>("id"),"kind":row.get::<_,String>("kind"),"name":row.get::<_,String>("name"),
            "description":row.get::<_,String>("description"),"user_mode":row.get::<_,Option<String>>("user_mode"),
            "revision":row.get::<_,i64>("revision"),"item_count":row.get::<_,i64>("item_count"),"preview":preview,
            "created_at":row.get::<_,chrono::DateTime<chrono::Utc>>("created_at"),"updated_at":row.get::<_,chrono::DateTime<chrono::Utc>>("updated_at")})
    }).collect();
    Ok(json!({"items":items,"has_more":has_more,"limit":limit,"offset":offset}))
}

fn user_json(row: &Row) -> Value {
    json!({"id":row.get::<_,i32>("id"),"username":row.get::<_,String>("username"),
        "deleted":row.get::<_,bool>("deleted"),"disabled":row.get::<_,bool>("disabled"),"locked":row.get::<_,bool>("locked")})
}

pub(super) async fn detail(pool: &Pool, user: &UserBaseI, id: Uuid) -> Result<Value> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    // Share lock keeps membership and revision from different edits from mixing.
    let row = tx.query_opt("SELECT * FROM user_config_group WHERE id=$1 AND owner_id=$2 AND (kind<>'user' OR $3=1) FOR SHARE", &[&id,&user.id,&user.role]).await?.ok_or_else(Error::missing)?;
    authorize(user, row_kind(&row)?)?;
    let users = tx.query("SELECT u.id,u.username,u.deleted_at IS NOT NULL AS deleted,u.disabled_at IS NOT NULL AS disabled,COALESCE(u.limit_login,false) AS locked \
        FROM user_config_group_member m JOIN users u ON u.id=m.user_id WHERE m.group_id=$1 ORDER BY u.id", &[&id]).await?;
    let result = json!({"id":id,"kind":row.get::<_,String>("kind"),"name":row.get::<_,String>("name"),
        "description":row.get::<_,String>("description"),"values":row.get::<_,Value>("entries"),
        "user_mode":row.get::<_,Option<String>>("user_mode"),"revision":row.get::<_,i64>("revision"),
        "user_ids":users.iter().map(|u|u.get::<_,i32>("id")).collect::<Vec<_>>(),"users":users.iter().map(user_json).collect::<Vec<_>>()});
    tx.commit().await?;
    Ok(result)
}

pub(super) async fn save(
    pool: &Pool,
    user: &UserBaseI,
    id: Option<Uuid>,
    input: Input,
    context: &AuditContext,
) -> Result<Value> {
    authorize(user, input.kind)?;
    let validated = validation::normalize(&input)?;
    if id.is_some() != input.expected_revision.is_some()
        || input.expected_revision.is_some_and(|r| r < 1)
    {
        return Err(Error::bad("更新须提供有效版本号，新建不能提供版本号"));
    }
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let capacity = crate::platform_capacity::read(&tx).await?.value;
    let existing = if let Some(id) = id {
        let row = owned(&tx, user, id, true).await?;
        if row_kind(&row)? != input.kind {
            return Err(Error::bad("创建后不能修改组类型"));
        }
        if Some(row.get::<_, i64>("revision")) != input.expected_revision {
            return Err(Error::conflict());
        }
        Some(row)
    } else {
        // Serialize only creates by this owner so parallel requests cannot exceed the cap.
        tx.query_one("SELECT id FROM users WHERE id=$1 FOR UPDATE", &[&user.id])
            .await?;
        if capacity.groups_per_account != 0 {
            let count: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM user_config_group WHERE owner_id=$1",
                    &[&user.id],
                )
                .await?
                .get(0);
            if count >= i64::from(capacity.groups_per_account) {
                return Err(Error::bad("已达到每账号配置组数量上限"));
            }
        }
        None
    };
    let group_id = id.unwrap_or_else(Uuid::now_v7);
    if input.kind == Kind::User && input.user_mode == Some(UserMode::Selected) {
        if capacity.members_per_group != 0
            && validated.user_ids.len() > capacity.members_per_group as usize
        {
            return Err(Error::bad("已超过用户组成员数量上限"));
        }
        // Retain already selected soft-deleted users for editing, but never add new deleted users.
        let rows = tx.query("SELECT u.id FROM users u WHERE u.id=ANY($1) AND u.role IN (1,2,3,4) \
            AND (u.deleted_at IS NULL OR EXISTS(SELECT 1 FROM user_config_group_member m WHERE m.group_id=$2 AND m.user_id=u.id)) FOR SHARE OF u", &[&validated.user_ids,&group_id]).await?;
        if rows.len() != validated.user_ids.len() {
            return Err(Error::bad("所选用户不存在、已删除或不是平台用户"));
        }
    }
    let user_mode = input.user_mode.map(UserMode::as_str);
    let revision: i64 = if existing.is_some() {
        tx.query_one("UPDATE user_config_group SET name=$2,description=$3,entries=$4,user_mode=$5,revision=revision+1,updated_at=NOW() WHERE id=$1 RETURNING revision",
            &[&group_id,&validated.name,&validated.description,&validated.entries,&user_mode]).await?.get(0)
    } else {
        tx.execute("INSERT INTO user_config_group(id,owner_id,kind,name,description,entries,user_mode) VALUES($1,$2,$3,$4,$5,$6,$7)",
            &[&group_id,&user.id,&input.kind.as_str(),&validated.name,&validated.description,&validated.entries,&user_mode]).await?;
        1
    };
    if input.kind == Kind::User {
        tx.execute(
            "DELETE FROM user_config_group_member WHERE group_id=$1",
            &[&group_id],
        )
        .await?;
        if !validated.user_ids.is_empty() {
            tx.execute("INSERT INTO user_config_group_member(group_id,user_id) SELECT $1,unnest($2::INT[])", &[&group_id,&validated.user_ids]).await?;
        }
    }
    let mut event = AuditEvent::user(
        "configuration",
        if id.is_some() {
            "config_group.update"
        } else {
            "config_group.create"
        },
        "success",
        user,
    )
    .resource("config_group", group_id.to_string());
    event.metadata = json!({"kind":input.kind,"revision":revision,"user_mode":user_mode,"entry_count":validated.entries.as_array().map(Vec::len),"member_count":validated.user_ids.len()});
    crate::audit::write(&tx, context, &event).await?;
    tx.commit().await?;
    Ok(json!({"id":group_id,"revision":revision}))
}

pub(super) async fn delete(
    pool: &Pool,
    user: &UserBaseI,
    id: Uuid,
    revision: i64,
    context: &AuditContext,
) -> Result<Value> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let row = owned(&tx, user, id, true).await?;
    if row.get::<_, i64>("revision") != revision {
        return Err(Error::conflict());
    }
    tx.execute("DELETE FROM user_config_group WHERE id=$1", &[&id])
        .await?;
    crate::audit::write(
        &tx,
        context,
        &AuditEvent::user("configuration", "config_group.delete", "success", user)
            .resource("config_group", id.to_string()),
    )
    .await?;
    tx.commit().await?;
    Ok(json!({"deleted":true}))
}

pub(super) async fn users(
    pool: &Pool,
    user: &UserBaseI,
    group: Option<Uuid>,
    search: &str,
    limit: i64,
    offset: i64,
) -> Result<Value> {
    authorize(user, Kind::User)?;
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let mode = if let Some(id) = group {
        let row = tx.query_opt("SELECT * FROM user_config_group WHERE id=$1 AND owner_id=$2 AND kind='user' FOR SHARE", &[&id,&user.id]).await?.ok_or_else(Error::missing)?;
        row.get::<_, Option<String>>("user_mode")
    } else {
        None
    };
    let rows = tx.query("SELECT u.id,u.username,false AS deleted,u.disabled_at IS NOT NULL AS disabled,COALESCE(u.limit_login,false) AS locked \
        FROM users u WHERE u.role IN (1,2,3,4) AND u.deleted_at IS NULL AND strpos(lower(u.username),lower($1))>0 \
        AND ($2::UUID IS NULL OR $3::TEXT='all' OR EXISTS(SELECT 1 FROM user_config_group_member m WHERE m.group_id=$2 AND m.user_id=u.id)) \
        ORDER BY u.id LIMIT $4 OFFSET $5", &[&search,&group,&mode,&(limit+1),&offset]).await?;
    let result = json!({"items":rows.iter().take(limit as usize).map(user_json).collect::<Vec<_>>(),"has_more":rows.len()>limit as usize,"limit":limit,"offset":offset});
    tx.commit().await?;
    Ok(result)
}

/// Resolve a bounded selection from a single database snapshot. User mode `all`
/// remains symbolic; callers must match current platform users when using it.
/// Business callers must separately enforce their permissions and size limits.
pub async fn resolve(pool: &Pool, user: &UserBaseI, kind: Kind, ids: &[Uuid]) -> Result<Resolved> {
    authorize(user, kind)?;
    if ids.is_empty() || ids.len() > MAX_SELECTION {
        return Err(Error::bad("请选择 1–50 个同类型组"));
    }
    let ids: Vec<Uuid> = ids
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let rows = tx.query("SELECT * FROM user_config_group WHERE id=ANY($1) AND owner_id=$2 AND kind=$3 ORDER BY id FOR SHARE", &[&ids,&user.id,&kind.as_str()]).await?;
    if rows.len() != ids.len() {
        return Err(Error::missing());
    }
    let mut result = Resolved {
        kind,
        values: json!([]),
        user_mode: None,
        user_ids: vec![],
        groups: rows
            .iter()
            .map(|r| GroupRevision {
                id: r.get("id"),
                revision: r.get("revision"),
                name: r.get("name"),
            })
            .collect(),
    };
    if kind == Kind::User {
        let all = rows
            .iter()
            .any(|r| r.get::<_, Option<String>>("user_mode").as_deref() == Some("all"));
        result.user_mode = Some(if all {
            UserMode::All
        } else {
            UserMode::Selected
        });
        if !all {
            // A single group was already checked on save. Keep the combination
            // budget for multi-group previews, but allow importing every stored member.
            let limit = (ids.len() > 1).then_some((MAX_RESOLVED_ENTRIES + 1) as i64);
            let members = tx.query("SELECT DISTINCT u.id FROM user_config_group_member m JOIN users u ON u.id=m.user_id \
                WHERE m.group_id=ANY($1) AND u.role IN (1,2,3,4) AND u.deleted_at IS NULL ORDER BY u.id LIMIT $2", &[&ids,&limit]).await?;
            if limit.is_some() && members.len() > MAX_RESOLVED_ENTRIES {
                return Err(Error::bad("合并后最多允许 10000 条内容"));
            }
            result.user_ids = members.iter().map(|r| r.get(0)).collect();
        }
    } else {
        let mut values = Vec::new();
        for row in &rows {
            let entries: Value = row.get("entries");
            for value in entries.as_array().into_iter().flatten() {
                if values.len() >= MAX_RESOLVED_ENTRIES {
                    return Err(Error::bad("合并前最多允许 10000 条内容"));
                }
                values.push(
                    value
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| value.to_string()),
                );
            }
        }
        result.values = validation::normalize_values(kind, &values, MAX_RESOLVED_ENTRIES)?;
    }
    tx.commit().await?;
    Ok(result)
}
