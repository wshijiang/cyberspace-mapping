//! One persistent library: bootstrap, optimistic drafts, immutable publications and reload.
use super::{rules, rules_cli};
use crate::{
    admin::UserBaseI,
    audit::{self, AuditContext, AuditEvent},
};
use actix_web::{HttpRequest, HttpResponse, ResponseError, http::StatusCode, web};
use chrono::{DateTime, NaiveDate, Utc};
use deadpool_postgres::Pool;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fmt, path::Path, sync::Arc, time::Duration};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Default, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ApplyMode {
    #[default]
    NewOnly,
    Existing,
    All,
}
impl ApplyMode {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::NewOnly => "new_only",
            Self::Existing => "existing",
            Self::All => "all",
        }
    }
}

type Result<T> = std::result::Result<T, Error>;
#[derive(Debug)]
struct Error(StatusCode, String);
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.1)
    }
}
impl std::error::Error for Error {}
impl ResponseError for Error {
    fn status_code(&self) -> StatusCode {
        self.0
    }
    fn error_response(&self) -> HttpResponse {
        HttpResponse::build(self.0).json(json!({"success":false,"message":self.1}))
    }
}
impl From<tokio_postgres::Error> for Error {
    fn from(e: tokio_postgres::Error) -> Self {
        internal(e)
    }
}
impl From<deadpool_postgres::PoolError> for Error {
    fn from(e: deadpool_postgres::PoolError) -> Self {
        internal(e)
    }
}
fn internal(e: impl fmt::Display) -> Error {
    tracing::error!(event="ProductRuleStorageError", error=%e);
    Error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "规则库操作失败，请稍后重试".into(),
    )
}
fn invalid(e: impl fmt::Display) -> Error {
    Error(StatusCode::BAD_REQUEST, e.to_string())
}
fn conflict() -> Error {
    Error(
        StatusCode::CONFLICT,
        "规则库已更新，请下载当前修改后重新加载".into(),
    )
}
fn admin(user: &UserBaseI) -> Result<()> {
    if user.role == 1 {
        Ok(())
    } else {
        Err(Error(
            StatusCode::FORBIDDEN,
            "仅管理员可以管理识别规则".into(),
        ))
    }
}
fn document(bytes: &[u8]) -> Result<(String, rules::RuleSet)> {
    let value = rules::normalize(bytes).map_err(invalid)?;
    let text = serde_json::to_string_pretty(&value).map_err(invalid)?;
    let rules = rules::RuleSet::compile(text.as_bytes()).map_err(invalid)?;
    Ok((text, rules))
}
fn reason(value: &str) -> Result<()> {
    if value.len() > 1000 || value.chars().any(|c| c.is_control() && c != '\n') {
        return Err(invalid("变更说明超长或含无效字符"));
    }
    Ok(())
}

pub(crate) async fn initialize(pool: &Pool, path: Option<&Path>) -> std::io::Result<()> {
    initialize_inner(pool, path)
        .await
        .map_err(std::io::Error::other)
}
async fn initialize_inner(pool: &Pool, path: Option<&Path>) -> Result<()> {
    let mut connection = pool.get().await?;
    let tx = connection.transaction().await?;
    tx.batch_execute("SET LOCAL lock_timeout='30s'").await?;
    tx.query_one("SELECT pg_advisory_xact_lock(734290112)", &[])
        .await?;
    tx.batch_execute(include_str!(
        "../../source/database/migrate_product_rules.sql"
    ))
    .await?;
    if tx
        .query_opt(
            "SELECT active_revision FROM product_rule_library WHERE singleton",
            &[],
        )
        .await?
        .is_none()
    {
        let bytes = match path {
            Some(p) => rules::read_limited(p, rules::MAX_FILE_BYTES).map_err(invalid)?,
            None => rules::BUILTIN.to_vec(),
        };
        let (text, compiled) = document(&bytes)?;
        let revision = i32::try_from(compiled.stamp.revision).map_err(invalid)?;
        tx.execute("INSERT INTO product_rule_version(revision,document,sha256,author,reason) VALUES($1,$2,$3,'startup','首次导入')", &[&revision,&text,&compiled.stamp.sha256]).await?;
        tx.execute(
            "INSERT INTO product_rule_library(singleton,active_revision,draft) VALUES(TRUE,$1,$2)",
            &[&revision, &text],
        )
        .await?;
    } else if path.is_some() {
        tracing::info!(
            event = "ProductRuleSeedSkipped",
            "规则库已初始化，启动文件不覆盖 Web 修改"
        );
    }
    tx.commit().await?;
    drop(connection);
    refresh(pool).await?;
    Ok(())
}
async fn refresh(pool: &Pool) -> Result<()> {
    let connection = pool.get().await?;
    let row = connection.query_one("SELECT v.revision,v.sha256 FROM product_rule_library l JOIN product_rule_version v ON v.revision=l.active_revision WHERE l.singleton", &[]).await?;
    let revision: i32 = row.get("revision");
    let sha: String = row.get("sha256");
    ensure_loaded(&connection, revision, &sha).await
}

// Querying a committed publication must not depend on the background refresh timer.
// Unchanged stamps keep the lightweight path; only a missing local version reads the package.
async fn ensure_loaded(
    connection: &deadpool_postgres::Client,
    revision: i32,
    sha: &str,
) -> Result<()> {
    let active = rules::active();
    if active.stamp.revision != revision as u32 || active.stamp.sha256 != sha {
        let row = connection
            .query_one(
                "SELECT document FROM product_rule_version WHERE revision=$1 AND sha256=$2",
                &[&revision, &sha],
            )
            .await?;
        let text: String = row.get("document");
        let compiled = rules::RuleSet::compile(text.as_bytes()).map_err(invalid)?;
        if compiled.stamp.revision != revision as u32 || compiled.stamp.sha256 != sha {
            return Err(internal("published rule stamp mismatch"));
        }
        rules::install(Arc::new(compiled));
        tracing::info!(event="ProductRulesLoaded", source="database", revision, sha256=%sha, "识别规则已加载");
    }
    Ok(())
}
pub(crate) async fn run(pool: Pool) {
    loop {
        if let Err(error) = refresh(&pool).await {
            tracing::warn!(event="ProductRuleRefreshFailed", %error);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

pub(crate) fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/product-rules")
            .app_data(web::JsonConfig::default().limit(2 * 1024 * 1024))
            .route("", web::get().to(show))
            .route("/status", web::get().to(show_progress))
            .route("/draft", web::put().to(save))
            .route("/validate", web::post().to(validate))
            .route("/publish", web::post().to(publish))
            .route("/restore/{revision}", web::post().to(restore))
            .route("/download", web::get().to(download))
            .route("/backfill", web::post().to(start_backfill))
            .route("/backfill/{action}", web::post().to(control_backfill)),
    );
}
async fn status(pool: &Pool) -> Result<Value> {
    let connection = pool.get().await?;
    let row = connection.query_one("SELECT l.*,v.document,v.sha256,v.apply_mode FROM product_rule_library l JOIN product_rule_version v ON v.revision=l.active_revision WHERE l.singleton", &[]).await?;
    let revision: i32 = row.get("active_revision");
    ensure_loaded(&connection, revision, row.get("sha256")).await?;
    let published: String = row.get("document");
    let draft: String = row.get("draft");
    let versions = connection.query("SELECT revision,sha256,author,reason,apply_mode,created_at::TEXT AS created FROM product_rule_version ORDER BY revision DESC LIMIT 100", &[]).await?.iter().map(|r| json!({"revision":r.get::<_,i32>("revision"),"sha256":r.get::<_,String>("sha256"),"author":r.get::<_,String>("author"),"mode":r.get::<_,String>("apply_mode"),"reason":r.get::<_,String>("reason"),"created_at":r.get::<_,String>("created")})).collect::<Vec<_>>();
    let backfill = job_status(&connection, revision).await?;
    let last_backfill_completed_at = last_completed_at(&connection).await?;
    Ok(
        json!({"revision":revision,"sha256":row.get::<_,String>("sha256"),"generation":row.get::<_,i64>("generation"),"document":serde_json::from_str::<Value>(&published).map_err(internal)?,"draft":serde_json::from_str::<Value>(&draft).map_err(internal)?,"draft_author":row.get::<_,String>("draft_author"),"draft_reason":row.get::<_,String>("draft_reason"),"versions":versions,"loaded":super::ruleset_stamp(),"backfill":backfill,"last_backfill_completed_at":last_backfill_completed_at,"mode":row.get::<_,String>("apply_mode")}),
    )
}
// Progress responses omit documents and history; a newly published stamp is installed before returning.
async fn progress_status(pool: &Pool) -> Result<Value> {
    let connection = pool.get().await?;
    let row=connection.query_one("SELECT l.active_revision,l.generation,v.sha256,v.apply_mode FROM product_rule_library l JOIN product_rule_version v ON v.revision=l.active_revision WHERE l.singleton",&[]).await?;
    let revision: i32 = row.get("active_revision");
    ensure_loaded(&connection, revision, row.get("sha256")).await?;
    let last_backfill_completed_at = last_completed_at(&connection).await?;
    Ok(
        json!({"revision":revision,"generation":row.get::<_,i64>("generation"),"sha256":row.get::<_,String>("sha256"),"mode":row.get::<_,String>("apply_mode"),"loaded":super::ruleset_stamp(),"backfill":job_status(&connection,revision).await?,"last_backfill_completed_at":last_backfill_completed_at}),
    )
}
async fn show_progress(pool: web::Data<Pool>, user: UserBaseI) -> Result<HttpResponse> {
    admin(&user)?;
    Ok(HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .json(json!({"success":true,"data":progress_status(&pool).await?})))
}
async fn show(pool: web::Data<Pool>, user: UserBaseI) -> Result<HttpResponse> {
    admin(&user)?;
    Ok(HttpResponse::Ok().json(json!({"success":true,"data":status(&pool).await?})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftInput {
    generation: i64,
    document: String,
    #[serde(default)]
    reason: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishInput {
    generation: i64,
    #[serde(default)]
    mode: ApplyMode,
    #[serde(default = "default_page")]
    page_size: i32,
    #[serde(default = "default_delay")]
    delay_ms: i32,
    #[serde(default)]
    reason: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateInput {
    document: String,
    fixtures: Option<Value>,
}
async fn record(
    tx: &deadpool_postgres::Transaction<'_>,
    req: &HttpRequest,
    user: &UserBaseI,
    action: &str,
    metadata: Value,
) -> Result<()> {
    let mut event = AuditEvent::user("configuration", action, "success", user)
        .resource("setting", "product_rules");
    event.metadata = metadata;
    audit::write(tx, &AuditContext::from_request(req), &event)
        .await
        .map_err(internal)?;
    Ok(())
}
async fn save(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    input: web::Json<DraftInput>,
) -> Result<HttpResponse> {
    admin(&user)?;
    reason(&input.reason)?;
    let (text, _) = document(input.document.as_bytes())?;
    let mut connection = pool.get().await?;
    let tx = connection.transaction().await?;
    let count = tx.execute("UPDATE product_rule_library SET draft=$2,generation=generation+1,draft_author=$3,draft_reason=$4,updated_at=clock_timestamp() WHERE singleton AND generation=$1", &[&input.generation,&text,&user.username,&input.reason]).await?;
    if count != 1 {
        return Err(conflict());
    }
    record(
        &tx,
        &req,
        &user,
        "product_rules.draft",
        json!({"generation":input.generation+1}),
    )
    .await?;
    tx.commit().await?;
    drop(connection);
    Ok(HttpResponse::Ok().json(json!({"success":true,"data":status(&pool).await?})))
}
async fn validate(user: UserBaseI, input: web::Json<ValidateInput>) -> Result<HttpResponse> {
    admin(&user)?;
    let (_, compiled) = document(input.document.as_bytes())?;
    let replay = input
        .fixtures
        .as_ref()
        .map(|f| rules_cli::replay_value(f.clone(), &compiled).map_err(invalid))
        .transpose()?;
    Ok(HttpResponse::Ok().json(json!({"success":true,"data":{"stamp":compiled.stamp,"rules":compiled.count(),"jarm_rules":compiled.jarm_rule_count(),"replay":replay}})))
}
async fn publish(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    input: web::Json<PublishInput>,
) -> Result<HttpResponse> {
    admin(&user)?;
    reason(&input.reason)?;
    if !(64..=2000).contains(&input.page_size) || !(0..=10000).contains(&input.delay_ms) {
        return Err(invalid("批量大小 64–2000，间隔 0–10000 毫秒"));
    }
    let mut connection = pool.get().await?;
    let tx = connection.transaction().await?;
    let row = tx.query_one("SELECT active_revision,draft,generation FROM product_rule_library WHERE singleton FOR UPDATE", &[]).await?;
    if row.get::<_, i64>("generation") != input.generation {
        return Err(conflict());
    }
    let next = row
        .get::<_, i32>("active_revision")
        .checked_add(1)
        .ok_or_else(|| invalid("规则版本已达上限"))?;
    let text: String = row.get("draft");
    let mut value = rules::normalize(text.as_bytes()).map_err(invalid)?;
    value["ruleset_revision"] = json!(next);
    let (text, compiled) = document(serde_json::to_string(&value).map_err(invalid)?.as_bytes())?;
    tx.execute("INSERT INTO product_rule_version(revision,document,sha256,author,reason,apply_mode) VALUES($1,$2,$3,$4,$5,$6)", &[&next,&text,&compiled.stamp.sha256,&user.username,&input.reason,&input.mode.name()]).await?;
    tx.execute("UPDATE product_rule_library SET active_revision=$1,draft=$2,generation=generation+1,draft_author=$3,draft_reason='',updated_at=clock_timestamp() WHERE singleton", &[&next,&text,&user.username]).await?;
    tx.execute("UPDATE product_rule_backfill SET status='superseded',claim_token=NULL,lease_expires_at=NULL,updated_at=clock_timestamp() WHERE status IN ('queued','running','paused')", &[]).await?;
    if input.mode != ApplyMode::NewOnly {
        enqueue(
            &tx,
            next,
            input.mode,
            input.page_size,
            input.delay_ms,
            None,
            None,
        )
        .await?;
    }
    record(
        &tx,
        &req,
        &user,
        "product_rules.publish",
        json!({"revision":next,"sha256":compiled.stamp.sha256,"reason":input.reason,"mode":input.mode}),
    )
    .await?;
    tx.commit().await?;
    drop(connection);
    rules::install(Arc::new(compiled));
    Ok(HttpResponse::Ok().json(json!({"success":true,"data":status(&pool).await?})))
}
async fn restore(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    revision: web::Path<i32>,
    input: web::Json<PublishInput>,
) -> Result<HttpResponse> {
    admin(&user)?;
    reason(&input.reason)?;
    let mut connection = pool.get().await?;
    let tx = connection.transaction().await?;
    let row = tx
        .query_opt(
            "SELECT document FROM product_rule_version WHERE revision=$1",
            &[&*revision],
        )
        .await?
        .ok_or_else(|| Error(StatusCode::NOT_FOUND, "历史版本不存在".into()))?;
    let text: String = row.get(0);
    let (_, _) = document(text.as_bytes())?;
    let count=tx.execute("UPDATE product_rule_library SET draft=$2,generation=generation+1,draft_author=$3,draft_reason=$4,updated_at=clock_timestamp() WHERE singleton AND generation=$1", &[&input.generation,&text,&user.username,&format!("恢复版本 {}：{}",*revision,input.reason)]).await?;
    if count != 1 {
        return Err(conflict());
    }
    record(
        &tx,
        &req,
        &user,
        "product_rules.restore_draft",
        json!({"revision":*revision}),
    )
    .await?;
    tx.commit().await?;
    drop(connection);
    Ok(HttpResponse::Ok().json(json!({"success":true,"data":status(&pool).await?})))
}
#[derive(Deserialize)]
struct DownloadQuery {
    revision: Option<i32>,
    #[serde(default)]
    draft: bool,
}
async fn download(
    pool: web::Data<Pool>,
    user: UserBaseI,
    query: web::Query<DownloadQuery>,
) -> Result<HttpResponse> {
    admin(&user)?;
    let connection = pool.get().await?;
    let row=if query.draft {
        connection.query_opt("SELECT draft AS document FROM product_rule_library WHERE singleton", &[]).await?
    } else {
        connection.query_opt("SELECT document FROM product_rule_version WHERE revision=COALESCE($1,(SELECT active_revision FROM product_rule_library WHERE singleton))", &[&query.revision]).await?
    }.ok_or_else(||Error(StatusCode::NOT_FOUND,"规则版本不存在".into()))?;
    Ok(HttpResponse::Ok()
        .insert_header(("Content-Type", "application/json; charset=utf-8"))
        .insert_header((
            "Content-Disposition",
            "attachment; filename=product-rules.json",
        ))
        .body(row.get::<_, String>("document")))
}

const BACKFILL_SLICES_PER_PHASE: u64 = 32;

fn compute_backfill_progress(
    mode: &str,
    status: &str,
    cursor: Option<&Value>,
    processed: i64,
) -> (u64, u64, u64, u64, Option<u8>) {
    let total_phases: u64 = if mode == "all" { 2 } else { 1 };
    let total_slices = total_phases * BACKFILL_SLICES_PER_PHASE;
    if status == "completed" {
        return (
            total_phases,
            total_phases,
            total_slices,
            total_slices,
            Some(100),
        );
    }
    let phase = cursor
        .and_then(|c| c.get("phase"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let slice = cursor
        .and_then(|c| c.get("slice"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let completed_slices =
        (phase.saturating_mul(BACKFILL_SLICES_PER_PHASE) + slice).min(total_slices);
    let progress_percent = if cursor.is_some() || processed > 0 {
        let pct = ((completed_slices as f64 / total_slices as f64) * 100.0).round() as i64;
        Some(pct.clamp(0, 99) as u8)
    } else {
        None
    };
    (
        phase.min(total_phases),
        total_phases,
        completed_slices,
        total_slices,
        progress_percent,
    )
}

async fn last_completed_at(
    connection: &deadpool_postgres::Client,
) -> Result<Option<DateTime<Utc>>> {
    let row = connection
        .query_one(
            "SELECT MAX(COALESCE(completed_at, updated_at)) FROM product_rule_backfill WHERE status = 'completed'",
            &[],
        )
        .await?;
    Ok(row.get(0))
}

async fn job_status(
    connection: &deadpool_postgres::Client,
    revision: i32,
) -> Result<Option<Value>> {
    Ok(connection
        .query_opt(
            "SELECT * FROM product_rule_backfill WHERE revision=$1",
            &[&revision],
        )
        .await?
        .map(|r| {
            let mode: String = r.get("mode");
            let status: String = r.get("status");
            let processed: i64 = r.get("processed");
            let cursor: Option<Value> = r.get("cursor");
            let start_at: Option<DateTime<Utc>> = r.get("start_at");
            let end_at: Option<DateTime<Utc>> = r.get("end_at");
            let (phase, total_phases, completed_slices, total_slices, progress_percent) =
                compute_backfill_progress(&mode, &status, cursor.as_ref(), processed);
            json!({
                "revision": revision,
                "mode": mode,
                "status": status,
                "run_id": r.get::<_, Option<Uuid>>("run_id"),
                "processed": processed,
                "updated": r.get::<_, i64>("updated_count"),
                "skipped": r.get::<_, i64>("skipped"),
                "completed": r.get::<_, bool>("completed"),
                "attempts": r.get::<_, i32>("attempts"),
                "last_error": r.get::<_, Option<String>>("last_error"),
                "requested_at": r.get::<_, Option<DateTime<Utc>>>("requested_at"),
                "failed_at": r.get::<_, Option<DateTime<Utc>>>("failed_at"),
                "completed_at": r.get::<_, Option<DateTime<Utc>>>("completed_at"),
                "updated_at": r.get::<_, DateTime<Utc>>("updated_at"),
                "start_at": start_at,
                "end_at": end_at,
                "time_scope": if start_at.is_some() && end_at.is_some() { "range" } else { "all" },
                "page_size": r.get::<_, i32>("page_size"),
                "delay_ms": r.get::<_, i32>("delay_ms"),
                "phase": phase,
                "total_phases": total_phases,
                "completed_slices": completed_slices,
                "total_slices": total_slices,
                "progress_percent": progress_percent,
            })
        }))
}
async fn enqueue(
    tx: &deadpool_postgres::Transaction<'_>,
    revision: i32,
    mode: ApplyMode,
    page_size: i32,
    delay_ms: i32,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
) -> Result<()> {
    tx.execute("INSERT INTO product_rule_backfill(revision,mode,status,run_id,page_size,delay_ms,attempts,requested_at,failed_at,completed_at,start_at,end_at) VALUES($1,$2,'queued',$3,$4,$5,0,clock_timestamp(),NULL,NULL,$6,$7) ON CONFLICT(revision) DO UPDATE SET mode=EXCLUDED.mode,status='queued',run_id=EXCLUDED.run_id,page_size=EXCLUDED.page_size,delay_ms=EXCLUDED.delay_ms,cursor=NULL,processed=0,skipped=0,updated_count=0,completed=FALSE,attempts=0,requested_at=clock_timestamp(),failed_at=NULL,completed_at=NULL,start_at=EXCLUDED.start_at,end_at=EXCLUDED.end_at,claim_token=NULL,lease_expires_at=NULL,last_error=NULL,updated_at=clock_timestamp()", &[&revision,&mode.name(),&Uuid::new_v4(),&page_size,&delay_ms,&start_at,&end_at]).await?;
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackfillInput {
    revision: i32,
    mode: ApplyMode,
    #[serde(default = "default_page")]
    page_size: i32,
    #[serde(default = "default_delay")]
    delay_ms: i32,
    #[serde(default)]
    time_scope: Option<String>,
    #[serde(default)]
    start_date: Option<NaiveDate>,
    #[serde(default)]
    end_date: Option<NaiveDate>,
    #[serde(default)]
    timezone: Option<String>,
}
fn default_page() -> i32 {
    512
}
fn default_delay() -> i32 {
    100
}
async fn resolve_backfill_time_range(
    pool: &Pool,
    input: &BackfillInput,
) -> Result<(Option<DateTime<Utc>>, Option<DateTime<Utc>>)> {
    match input.time_scope.as_deref() {
        None | Some("all") if input.start_date.is_none() && input.end_date.is_none() => {
            Ok((None, None))
        }
        Some("range") | None => {
            let (Some(start_date), Some(end_date), Some(timezone)) =
                (input.start_date, input.end_date, input.timezone.as_deref())
            else {
                return Err(invalid("请选择完整的开始日期、结束日期和时区"));
            };
            let settings = crate::system_time::refresh(pool).await.map_err(internal)?;
            if timezone != settings.document.timezone {
                return Err(Error(
                    StatusCode::CONFLICT,
                    "系统时区已改变，请重新打开重算窗口。".into(),
                ));
            }
            let zone = timezone
                .parse()
                .map_err(|_| internal("invalid configured timezone"))?;
            let (start_at, end_at) =
                crate::system_time::calendar_date_range(start_date, end_date, zone, Utc::now())
                    .map_err(invalid)?;
            Ok((Some(start_at), Some(end_at)))
        }
        _ => Err(invalid("不支持的时间范围类型")),
    }
}
async fn start_backfill(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    input: web::Json<BackfillInput>,
) -> Result<HttpResponse> {
    admin(&user)?;
    if input.mode == ApplyMode::NewOnly
        || !(64..=2000).contains(&input.page_size)
        || !(0..=10000).contains(&input.delay_ms)
    {
        return Err(invalid(
            "请选择存量更新模式，批量大小 64–2000，间隔 0–10000 毫秒",
        ));
    }
    let (start_at, end_at) = resolve_backfill_time_range(&pool, &input).await?;
    let mut connection = pool.get().await?;
    let tx = connection.transaction().await?;
    let revision: i32 = tx
        .query_one(
            "SELECT active_revision FROM product_rule_library WHERE singleton FOR UPDATE",
            &[],
        )
        .await?
        .get(0);
    if revision != input.revision {
        return Err(conflict());
    }
    if let Some(row) = tx
        .query_opt(
            "SELECT status FROM product_rule_backfill WHERE revision=$1 FOR UPDATE",
            &[&revision],
        )
        .await?
        && matches!(
            row.get::<_, String>(0).as_str(),
            "queued" | "running" | "paused"
        )
    {
        return Err(Error(
            StatusCode::CONFLICT,
            "已有更新任务，请先暂停或取消".into(),
        ));
    }
    enqueue(
        &tx,
        revision,
        input.mode,
        input.page_size,
        input.delay_ms,
        start_at,
        end_at,
    )
    .await?;
    record(
        &tx,
        &req,
        &user,
        "product_rules.backfill_start",
        json!({
            "revision": revision,
            "mode": input.mode,
            "page_size": input.page_size,
            "delay_ms": input.delay_ms,
            "time_scope": if start_at.is_some() { "range" } else { "all" },
            "start_at": start_at,
            "end_at": end_at,
        }),
    )
    .await?;
    tx.commit().await?;
    drop(connection);
    Ok(HttpResponse::Ok().json(json!({"success":true,"data":status(&pool).await?})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlInput {
    revision: i32,
    run_id: Uuid,
}
async fn control_backfill(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    action: web::Path<String>,
    input: web::Json<ControlInput>,
) -> Result<HttpResponse> {
    admin(&user)?;
    let next = match action.as_str() {
        "pause" => "paused",
        "resume" => "queued",
        "cancel" => "cancelled",
        "restart" => "queued",
        _ => return Err(invalid("未知任务操作")),
    };
    let mut connection = pool.get().await?;
    let tx = connection.transaction().await?;
    let active: i32 = tx
        .query_one(
            "SELECT active_revision FROM product_rule_library WHERE singleton FOR UPDATE",
            &[],
        )
        .await?
        .get(0);
    if active != input.revision {
        return Err(conflict());
    }
    let row = tx
        .query_opt(
            "SELECT status FROM product_rule_backfill WHERE revision=$1 AND run_id=$2 FOR UPDATE",
            &[&input.revision, &input.run_id],
        )
        .await?
        .ok_or_else(conflict)?;
    let previous: String = row.get(0);
    let allowed = match action.as_str() {
        "resume" => previous == "paused",
        "pause" => matches!(previous.as_str(), "queued" | "running"),
        "cancel" => matches!(
            previous.as_str(),
            "queued" | "running" | "paused" | "failed"
        ),
        "restart" => matches!(
            previous.as_str(),
            "queued" | "running" | "paused" | "failed" | "cancelled" | "completed"
        ),
        _ => false,
    };
    if !allowed {
        return Err(conflict());
    }
    if action.as_str() == "restart" {
        let next_run_id = Uuid::new_v4();
        tx.execute(
            "UPDATE product_rule_backfill
             SET status='queued',
                 run_id=$3,
                 cursor=NULL,
                 processed=0,
                 skipped=0,
                 updated_count=0,
                 completed=FALSE,
                 attempts=0,
                 requested_at=clock_timestamp(),
                 failed_at=NULL,
                 completed_at=NULL,
                 claim_token=NULL,
                 lease_expires_at=NULL,
                 last_error=NULL,
                 updated_at=clock_timestamp()
             WHERE revision=$1 AND run_id=$2",
            &[&input.revision, &input.run_id, &next_run_id],
        )
        .await?;
    } else {
        tx.execute(
            "UPDATE product_rule_backfill SET status=$3,claim_token=NULL,lease_expires_at=NULL,updated_at=clock_timestamp() WHERE revision=$1 AND run_id=$2",
            &[&input.revision, &input.run_id, &next],
        )
        .await?;
    }
    record(
        &tx,
        &req,
        &user,
        "product_rules.backfill_control",
        json!({"revision":active,"run_id":input.run_id,"action":*action}),
    )
    .await?;
    tx.commit().await?;
    drop(connection);
    Ok(HttpResponse::Ok().json(json!({"success":true,"data":status(&pool).await?})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;

    fn user(role: i32) -> UserBaseI {
        UserBaseI {
            id: 1,
            username: "rule-admin".into(),
            role,
            email: None,
            limit_login: false,
            enable_2fa: false,
        }
    }
    #[test]
    fn library_roundtrip_preserves_complete_default_package() {
        let (text, first) = document(rules::BUILTIN).unwrap();
        let (again, second) = document(text.as_bytes()).unwrap();
        assert_eq!(text, again);
        assert_eq!(first.stamp, second.stamp);
        assert_eq!(first.jarm_rule_count(), 14);
        assert!(admin(&user(1)).is_ok());
        for role in [0, 2, 3, 4] {
            assert_eq!(admin(&user(role)).unwrap_err().0, StatusCode::FORBIDDEN);
        }
    }
    #[test]
    fn v2_can_edit_and_disable_historical_jarm_without_recompilation() {
        let original = rules::default_document();
        let mut edited = original.clone();
        let fingerprint = edited["jarm_rules"][0]["fingerprints"][0]
            .as_str()
            .unwrap()
            .to_owned();
        edited["jarm_rules"][0]["name"] = json!("Edited research label");
        let (_, snapshot) = document(edited.to_string().as_bytes()).unwrap();
        let rule = snapshot.jarm_rule(&fingerprint).unwrap();
        assert_eq!(rule.reference().name, "Edited research label");
        edited["jarm_rules"][0]["enabled"] = json!(false);
        let (_, next) = document(edited.to_string().as_bytes()).unwrap();
        assert!(next.jarm_rule(&fingerprint).is_none());
        assert!(snapshot.jarm_rule(&fingerprint).is_some());
        edited["jarm_rules"][1]["fingerprints"][0] = json!(fingerprint);
        assert!(
            document(edited.to_string().as_bytes()).is_err(),
            "disabled fingerprints also participate in uniqueness validation"
        );
    }
    #[test]
    fn controlled_evaluators_remain_configurable_and_closed_to_unknown_engines() {
        let mut value = rules::default_document();
        value["native_rules"][0]["enabled"] = json!(false);
        let (_, pack) = document(value.to_string().as_bytes()).unwrap();
        assert!(
            pack.native_rule("cobalt_strike_default_certificate")
                .is_none()
        );
        value["native_rules"][0]["id"] = json!("arbitrary_script");
        assert!(document(value.to_string().as_bytes()).is_err());
    }
    #[test]
    fn backfill_progress_computes_slice_percentage_for_existing_and_all_modes() {
        assert_eq!(
            compute_backfill_progress("existing", "queued", None, 0),
            (0, 1, 0, 32, None)
        );
        let cursor = json!({"phase": 0, "slice": 16});
        assert_eq!(
            compute_backfill_progress("existing", "running", Some(&cursor), 200),
            (0, 1, 16, 32, Some(50))
        );
        let all_cursor = json!({"phase": 1, "slice": 16});
        assert_eq!(
            compute_backfill_progress("all", "running", Some(&all_cursor), 500),
            (1, 2, 48, 64, Some(75))
        );
        assert_eq!(
            compute_backfill_progress("all", "completed", None, 1000),
            (2, 2, 64, 64, Some(100))
        );
    }
    #[actix_web::test]
    #[ignore = "requires disposable PRODUCT_RULE_TEST_DATABASE_URL"]
    async fn publication_lifecycle_conflicts_restart_restore_and_audit() {
        let mut config: tokio_postgres::Config = std::env::var("PRODUCT_RULE_TEST_DATABASE_URL")
            .expect("disposable database")
            .parse()
            .unwrap();
        let schema = format!("product_rules_{}", uuid::Uuid::new_v4().simple());
        config.options(format!("-c search_path={schema}"));
        let pool = Pool::builder(deadpool_postgres::Manager::new(
            config,
            tokio_postgres::NoTls,
        ))
        .max_size(1)
        .build()
        .unwrap();
        let connection = pool.get().await.unwrap();
        connection
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        connection
            .batch_execute(include_str!("../../source/database/init.sql"))
            .await
            .unwrap();
        connection
            .execute(
                "INSERT INTO users(id,username,password,role) VALUES(1,'rule-admin','fixture',1)",
                &[],
            )
            .await
            .unwrap();
        drop(connection);
        initialize_inner(&pool, None).await.unwrap();
        initialize_inner(&pool, Some(Path::new("/missing/seed.json")))
            .await
            .unwrap();
        let initial = status(&pool).await.unwrap();
        let progress = progress_status(&pool).await.unwrap();
        assert_eq!(progress["revision"], initial["revision"]);
        for field in ["document", "draft", "versions"] {
            assert!(progress.get(field).is_none());
        }
        assert!(progress.to_string().len() < 1024);
        assert!(initial.to_string().len() > progress.to_string().len() * 10);

        assert!(
            initial["backfill"].is_null(),
            "first startup must not scan existing data"
        );
        let revision = initial["revision"].as_i64().unwrap();
        let generation = initial["generation"].as_i64().unwrap();
        let mut draft = initial["draft"].clone();
        draft["jarm_rules"][0]["name"] = json!("Changed label");
        let req = || TestRequest::default().to_http_request();
        let input = || {
            web::Json(DraftInput {
                generation,
                document: draft.to_string(),
                reason: "research update".into(),
            })
        };
        save(req(), web::Data::new(pool.clone()), user(1), input())
            .await
            .unwrap();
        assert_eq!(
            save(req(), web::Data::new(pool.clone()), user(1), input())
                .await
                .unwrap_err()
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(status(&pool).await.unwrap()["revision"], revision);
        assert_eq!(
            publish(
                req(),
                web::Data::new(pool.clone()),
                user(2),
                web::Json(PublishInput {
                    mode: ApplyMode::NewOnly,
                    page_size: 512,
                    delay_ms: 100,
                    generation: generation + 1,
                    reason: String::new()
                })
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::FORBIDDEN
        );
        publish(
            req(),
            web::Data::new(pool.clone()),
            user(1),
            web::Json(PublishInput {
                mode: ApplyMode::NewOnly,
                page_size: 512,
                delay_ms: 100,
                generation: generation + 1,
                reason: "publish".into(),
            }),
        )
        .await
        .unwrap();
        let published = status(&pool).await.unwrap();
        assert_eq!(published["revision"], revision + 1);
        assert_eq!(published["loaded"]["revision"], revision + 1);
        assert_eq!(
            published["document"]["jarm_rules"][0]["name"],
            "Changed label"
        );
        assert!(
            published["backfill"].is_null(),
            "new-only publication must not enqueue work"
        );

        start_backfill(
            req(),
            web::Data::new(pool.clone()),
            user(1),
            web::Json(BackfillInput {
                revision: (revision + 1) as i32,
                mode: ApplyMode::Existing,
                page_size: 64,
                delay_ms: 100,
                time_scope: None,
                start_date: None,
                end_date: None,
                timezone: None,
            }),
        )
        .await
        .unwrap();
        let job = status(&pool).await.unwrap()["backfill"].clone();
        assert_eq!(job["mode"], "existing");
        assert_eq!(job["status"], "queued");
        let run_id: Uuid = serde_json::from_value(job["run_id"].clone()).unwrap();
        for (action, expected) in [
            ("pause", "paused"),
            ("resume", "queued"),
            ("cancel", "cancelled"),
        ] {
            control_backfill(
                req(),
                web::Data::new(pool.clone()),
                user(1),
                web::Path::from(action.to_owned()),
                web::Json(ControlInput {
                    revision: (revision + 1) as i32,
                    run_id,
                }),
            )
            .await
            .unwrap();
            assert_eq!(status(&pool).await.unwrap()["backfill"]["status"], expected);
        }
        start_backfill(
            req(),
            web::Data::new(pool.clone()),
            user(1),
            web::Json(BackfillInput {
                revision: (revision + 1) as i32,
                mode: ApplyMode::All,
                page_size: 512,
                delay_ms: 0,
                time_scope: None,
                start_date: None,
                end_date: None,
                timezone: None,
            }),
        )
        .await
        .unwrap();
        assert_ne!(
            status(&pool).await.unwrap()["backfill"]["run_id"],
            job["run_id"]
        );
        assert_eq!(
            control_backfill(
                req(),
                web::Data::new(pool.clone()),
                user(1),
                web::Path::from("cancel".to_owned()),
                web::Json(ControlInput {
                    revision: (revision + 1) as i32,
                    run_id
                })
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::CONFLICT
        );
        let generation = published["generation"].as_i64().unwrap();
        restore(
            req(),
            web::Data::new(pool.clone()),
            user(1),
            web::Path::from(revision as i32),
            web::Json(PublishInput {
                mode: ApplyMode::NewOnly,
                page_size: 512,
                delay_ms: 100,
                generation,
                reason: String::new(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(status(&pool).await.unwrap()["revision"], revision + 1);
        publish(
            req(),
            web::Data::new(pool.clone()),
            user(1),
            web::Json(PublishInput {
                mode: ApplyMode::NewOnly,
                page_size: 512,
                delay_ms: 100,
                generation: generation + 1,
                reason: "rollback".into(),
            }),
        )
        .await
        .unwrap();
        let restored = status(&pool).await.unwrap();
        assert_eq!(restored["revision"], revision + 2);
        assert_eq!(
            restored["document"]["jarm_rules"],
            initial["document"]["jarm_rules"]
        );
        assert_eq!(
            pool.get()
                .await
                .unwrap()
                .query_one(
                    "SELECT count(*) FROM audit_event WHERE action LIKE 'product_rules.%'",
                    &[]
                )
                .await
                .unwrap()
                .get::<_, i64>(0),
            9
        );
        let row = pool
            .get()
            .await
            .unwrap()
            .query_one(
                "SELECT status FROM product_rule_backfill WHERE revision=$1",
                &[&((revision + 1) as i32)],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, String>(0), "superseded");
        for mode in [ApplyMode::Existing, ApplyMode::All] {
            let latest = status(&pool).await.unwrap();
            publish(
                req(),
                web::Data::new(pool.clone()),
                user(1),
                web::Json(PublishInput {
                    generation: latest["generation"].as_i64().unwrap(),
                    mode,
                    page_size: 128,
                    delay_ms: 10,
                    reason: "mode check".into(),
                }),
            )
            .await
            .unwrap();
            let latest = status(&pool).await.unwrap();
            assert_eq!(latest["backfill"]["mode"], mode.name());
            assert_eq!(latest["backfill"]["status"], "queued");
        }
        // Simulate another instance committing new-only publications without installing
        // them in this process. Neither the two-second refresher nor backfill runs here.
        for lightweight in [true, false] {
            let old_stamp = super::super::ruleset_stamp();
            let next = old_stamp.revision as i32 + 1;
            let mut remote = initial["document"].clone();
            remote["ruleset_revision"] = json!(next);
            let (text, compiled) = document(remote.to_string().as_bytes()).unwrap();
            let sha = compiled.stamp.sha256;
            let mut connection = pool.get().await.unwrap();
            let tx = connection.transaction().await.unwrap();
            tx.execute("INSERT INTO product_rule_version(revision,document,sha256,author,reason,apply_mode) VALUES($1,$2,$3,'other-instance','remote publish','new_only')", &[&next,&text,&sha]).await.unwrap();
            tx.execute("UPDATE product_rule_library SET active_revision=$1,draft=$2,generation=generation+1 WHERE singleton", &[&next,&text]).await.unwrap();
            tx.commit().await.unwrap();
            drop(connection);
            assert_eq!(super::super::ruleset_stamp(), old_stamp);
            let observed = if lightweight {
                progress_status(&pool).await.unwrap()
            } else {
                status(&pool).await.unwrap()
            };
            assert_eq!(observed["revision"], next);
            assert_eq!(observed["loaded"]["revision"], next);
            assert_eq!(observed["loaded"]["sha256"], sha);
            assert!(observed["backfill"].is_null());
            if lightweight {
                assert!(observed.get("document").is_none());
                assert!(observed.get("draft").is_none());
                assert!(observed.get("versions").is_none());
                assert!(observed.to_string().len() < 1024);
            }
        }
        pool.get()
            .await
            .unwrap()
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }
}

#[cfg(test)]
mod compatibility_tests {
    use super::*;
    #[test]
    fn legacy_jarm_capacity_survives_default_sample_migration() {
        let jarm:Vec<_>=(1..=128).map(|n|json!({"id":format!("lab_{n}"),"name":format!("Lab {n}"),"fingerprints":[format!("{n:062x}")]})).collect();
        let (_, compiled) = document(
            json!({"schema_version":1,"ruleset_revision":11,"rules":[],"jarm_rules":jarm})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(compiled.jarm_rule_count(), 142);
    }
}
