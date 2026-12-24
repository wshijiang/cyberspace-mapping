//! Resource-scoped, lossy invalidations. Queries remain the source of truth.
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use actix_web::{HttpRequest, HttpResponse, http::Method, web};
use deadpool_postgres::Pool;
use futures_util::StreamExt;
use serde::Deserialize;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::{
    admin::{UserBaseI, UserSession},
    config::DatabaseConfig,
    handlers::system_resources::LiveHistory,
    login::{LoginToken, SessionCheck},
    runtime_config::RuntimeConfig,
    sse_settings::SseLimits,
};

const ROUTES: &[(&str, &str)] = &[
    ("/api/data/system-data/events", "system_data"),
    ("/api/dashboard/overview/events", "dashboard"),
    ("/api/data/system-resource-history/events", "system_history"),
    ("/api/data/database-size-history/events", "system_history"),
    ("/api/scanner/list/events", "scanners"),
    ("/api/scanner/{id}/events", "scanner_detail"),
    (
        "/api/scanner/{id}/diagnostic-jobs/events",
        "scanner_diagnostics",
    ),
    (
        "/api/scanner/{id}/latency-history/events",
        "scanner_latency",
    ),
    ("/api/admin/backups/jobs/events", "backups"),
    ("/api/admin/backups/summary/events", "backup_repository"),
    (
        "/api/admin/backups/elasticsearch/restore-mode/events",
        "es_restore_mode",
    ),
    ("/api/admin/backups/elasticsearch/jobs/events", "es_backups"),
    ("/api/admin/system-maintenance/events", "maintenance"),
    ("/api/access/events", "access"),
    ("/api/system/preferences/events", "preferences"),
    ("/api/analysis/statistics/cache/events", "statistics_cache"),
    ("/api/product-rules/status/events", "product_rules"),
    ("/api/syslog/status/events", "syslog_status"),
    ("/api/syslog/backfill/events", "syslog_jobs"),
    ("/api/intel/sources/events", "intel_sources"),
    ("/api/intel/jobs/events", "intel_jobs"),
    ("/api/intel/articles/events", "intel_articles"),
    (
        "/api/notifications/deliveries/events",
        "notification_deliveries",
    ),
    (
        "/api/notifications/deliveries/{id}/events",
        "notification_deliveries",
    ),
    (
        "/api/notifications/channels/{id}/feishu-binding/events",
        "feishu_binding",
    ),
    ("/api/open-platform/overview/events", "platform_overview"),
    ("/api/open-platform/jobs/events", "platform_jobs"),
    (
        "/api/open-platform/deliveries/events",
        "platform_deliveries",
    ),
    ("/api/data-import/tasks/events", "imports"),
    ("/api/data-export/tasks/events", "exports"),
    ("/api/federation/runs/events", "federation"),
    ("/api/federation/runs/{id}/events", "federation"),
    ("/api/domain-discovery/jobs/events", "discovery"),
    ("/api/domain-scopes/events", "domain_scopes"),
    ("/api/domain-scopes/{id}/events", "domain_scopes"),
    ("/api/domain-discovery/jobs/{id}/events", "discovery"),
    ("/api/reports/events", "reports"),
    ("/api/reports/{id}/events", "reports"),
    ("/api/task/{id}/events", "tasks"),
    ("/api/inbox/events", "inbox"),
    ("/api/target-monitor/rules/events", "monitor_rules"),
    ("/api/target-monitor/changes/events", "monitor_rules"),
    (
        "/api/target-monitor/rules/{id}/runs/events",
        "monitor_rules",
    ),
    (
        "/api/target-monitor/runs/{id}/changes/events",
        "monitor_runs",
    ),
];

/// Only registered event routes inherit the corresponding query's route policy.
pub(crate) fn query_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix("/events")?;
    // Match only explicit registered templates; an arbitrary /events suffix grants nothing.
    if ROUTES.iter().any(|(template, _)| {
        let parts: Vec<_> = template.split('/').collect();
        let actual: Vec<_> = path.split('/').collect();
        parts.len() == actual.len()
            && parts.iter().zip(actual).all(|(part, value)| {
                if *part == "{id}" {
                    Uuid::parse_str(value).is_ok()
                } else {
                    *part == value
                }
            })
    }) && base != "/api/inbox"
    {
        return Some(base);
    }

    if matches!(
        base,
        "/api/data-import/tasks"
            | "/api/data-export/tasks"
            | "/api/federation/runs"
            | "/api/domain-discovery/jobs"
            | "/api/domain-scopes"
            | "/api/reports"
            | "/api/target-monitor/rules"
            | "/api/target-monitor/changes"
    ) {
        return Some(base);
    }
    if [
        ("/api/target-monitor/rules/", "/runs"),
        ("/api/target-monitor/runs/", "/changes"),
    ]
    .iter()
    .any(|(prefix, suffix)| {
        base.strip_prefix(prefix)
            .and_then(|tail| tail.strip_suffix(suffix))
            .is_some_and(|id| Uuid::parse_str(id).is_ok())
    }) {
        return Some(base);
    }
    if base == "/api/inbox" {
        return Some("/api/inbox/unread-count");
    }
    [
        "/api/task/",
        "/api/reports/",
        "/api/federation/runs/",
        "/api/domain-discovery/jobs/",
        "/api/domain-scopes/",
    ]
    .iter()
    .any(|prefix| {
        base.strip_prefix(prefix)
            .is_some_and(|id| Uuid::parse_str(id).is_ok())
    })
    .then_some(base)
}

#[derive(Clone, Debug, Deserialize)]
struct Change {
    resource: String,
    key: String,
    owner: Option<i32>,
    execution: Option<String>,
    sample_times: Option<Vec<i64>>,
}

#[derive(Clone)]
pub(crate) struct ResourceEvents {
    sender: broadcast::Sender<Change>,
    online: Arc<AtomicBool>,
    limits: RuntimeConfig<SseLimits>,
    connections: Arc<Mutex<ConnectionCounts>>,
    active: Arc<Mutex<HashMap<&'static str, usize>>>,
}

#[derive(Default)]
struct ConnectionCounts {
    total: u64,
    by_session: HashMap<[u8; 32], SessionStreams>,
}

type HeartbeatCheck = tokio::sync::OnceCell<Result<SessionCheck, ()>>;

#[derive(Default)]
struct SessionStreams {
    count: u64,
    checking: std::sync::Weak<HeartbeatCheck>,
    probes: tokio::sync::watch::Sender<()>,
    last_probe: Option<tokio::time::Instant>,
}

impl ResourceEvents {
    pub fn new(limits: RuntimeConfig<SseLimits>) -> Self {
        Self {
            sender: broadcast::channel(512).0,
            online: Arc::new(AtomicBool::new(false)),
            limits,
            connections: Arc::default(),
            active: Arc::default(),
        }
    }

    async fn lease(&self, session: &str) -> Option<Lease> {
        let session_key = openssl::sha::sha256(session.as_bytes());
        let limits = self.limits.get().await.value;
        let mut connections = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        if limits.per_instance != 0 && connections.total >= u64::from(limits.per_instance) {
            return None;
        }
        let session = connections.by_session.entry(session_key).or_default();
        if limits.per_session != 0 && session.count >= u64::from(limits.per_session) {
            return None;
        }
        session.count += 1;
        let probes = session.probes.subscribe();
        connections.total += 1;
        Some(Lease {
            probes,
            session_key,
            connections: self.connections.clone(),
        })
    }

    // An idle HTTP/1 stream may not observe a peer FIN until a write, and the
    // first write can succeed before the reset arrives. Probe only this session
    // under pressure. Never reclaim a lease until the response actually drops.
    async fn admit(&self, token: &str) -> Option<Lease> {
        if let Some(lease) = self.lease(token).await {
            return Some(lease);
        }
        let key = openssl::sha::sha256(token.as_bytes());
        let now = tokio::time::Instant::now();
        let wait_until = {
            let mut counts = self.connections.lock().unwrap_or_else(|e| e.into_inner());
            let session = counts.by_session.get_mut(&key)?;
            let start = match session.last_probe {
                Some(at) if now.duration_since(at) < Duration::from_secs(2) => at,
                _ => {
                    session.last_probe = Some(now);
                    let sender = session.probes.clone();
                    sender.send_replace(());
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        sender.send_replace(());
                    });
                    now
                }
            };
            start + Duration::from_millis(250)
        };
        tokio::time::sleep_until(wait_until).await;
        self.lease(token).await
    }

    pub(crate) fn usage(&self) -> serde_json::Value {
        let counts = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        serde_json::json!({"connections":counts.total,"sessions":counts.by_session.len()})
    }

    fn active(&self, resource: &str) -> bool {
        self.active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(resource)
            .copied()
            .unwrap_or(0)
            > 0
    }

    fn publish(&self, resource: &str, key: String) {
        let _ = self.sender.send(Change {
            resource: resource.into(),
            key,
            owner: None,
            execution: None,
            sample_times: None,
        });
    }

    fn availability(&self, online: bool) {
        self.online.store(online, Ordering::Release);
        let _ = self.sender.send(Change {
            resource: "*".into(),
            key: String::new(),
            owner: None,
            execution: None,
            sample_times: None,
        });
    }
}

struct Lease {
    probes: tokio::sync::watch::Receiver<()>,
    session_key: [u8; 32],
    connections: Arc<Mutex<ConnectionCounts>>,
}
impl Lease {
    // Share only an unfinished lookup. Every stream checks its own route and scope.
    fn heartbeat_check(&self) -> Arc<HeartbeatCheck> {
        let mut counts = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        let Some(session) = counts.by_session.get_mut(&self.session_key) else {
            return Arc::default();
        };
        if let Some(check) = session
            .checking
            .upgrade()
            .filter(|check| check.get().is_none())
        {
            return check;
        }
        let check = Arc::default();
        session.checking = Arc::downgrade(&check);
        check
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let mut connections = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = connections.by_session.get_mut(&self.session_key) {
            session.count -= 1;
            if session.count == 0 {
                connections.by_session.remove(&self.session_key);
            }
            connections.total -= 1;
        }
    }
}

struct ActiveResource {
    resource: &'static str,
    active: Arc<Mutex<HashMap<&'static str, usize>>>,
}
impl Drop for ActiveResource {
    fn drop(&mut self) {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = active.get_mut(self.resource) {
            *count -= 1;
            if *count == 0 {
                active.remove(self.resource);
            }
        }
    }
}

/// Refresh heartbeat telemetry and time-dependent presence from one shared sample,
/// only while a relevant view is open.
pub(crate) async fn sample_presence(pool: Pool, events: ResourceEvents) {
    let mut previous = HashMap::new();
    let sql = format!(
        "SELECT scanner_id, jsonb_build_array(last_seen_at, last_seen_at >= NOW()-({})*INTERVAL '1 second', latency_measured_at >= NOW()-({})*INTERVAL '1 second', registration_token_expires_at > NOW()) FROM scanner_info WHERE deleted_at IS NULL",
        crate::scanner_health::seconds_sql(),
        crate::scanner_health::latency_stale_seconds_sql()
    );
    loop {
        if ["scanners", "scanner_detail", "dashboard"]
            .iter()
            .any(|r| events.active(r))
        {
            if let Ok(client) = pool.get().await {
                if let Ok(rows) = client.query(&sql, &[]).await {
                    let next: HashMap<String, serde_json::Value> = rows
                        .into_iter()
                        .map(|row| (row.get(0), row.get(1)))
                        .collect();
                    for (key, value) in &next {
                        if previous.get(key) != Some(value) {
                            for resource in ["scanners", "scanner_detail", "dashboard"] {
                                events.publish(resource, key.clone());
                            }
                        }
                    }
                    previous = next;
                }
            }
        } else {
            previous.clear();
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// pgBackRest may run through systemd outside this process/database. Sample once
/// per instance with observers, compare the result, and publish only actual changes.
pub(crate) async fn sample_backup(
    manager: web::Data<crate::backup::BackupManager>,
    events: ResourceEvents,
) {
    let mut previous = None;
    loop {
        if events.active("backup_repository") {
            let current = (manager.info().await, manager.operation_running());
            if previous.as_ref() != Some(&current) {
                events.publish("backup_repository", String::new());
                previous = Some(current);
            }
        } else {
            previous = None;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// One dedicated LISTEN connection per process; never lease a pool connection
/// for the lifetime of a browser stream. Reconnects invalidate every observer.
pub(crate) async fn listen(database: DatabaseConfig, events: ResourceEvents) {
    let mut config = tokio_postgres::Config::new();
    config
        .host(&database.host)
        .port(database.port)
        .user(&database.username)
        .password(&database.password)
        .dbname(&database.db_name)
        .connect_timeout(Duration::from_secs(10));
    listen_connection(config, events).await;
}

async fn listen_connection(config: tokio_postgres::Config, events: ResourceEvents) {
    loop {
        if let Ok((client, mut connection)) = config.connect(tokio_postgres::NoTls).await {
            let pump = async {
                let mut messages = futures_util::stream::poll_fn(|cx| connection.poll_message(cx));
                while let Some(Ok(message)) = messages.next().await {
                    if let tokio_postgres::AsyncMessage::Notification(notification) = message {
                        if notification.channel() == "nm_resource_events" {
                            if let Ok(change) =
                                serde_json::from_str::<Change>(notification.payload())
                            {
                                let _ = events.sender.send(change);
                            }
                        }
                    }
                }
            };
            let registration = async {
                if client
                    .batch_execute("LISTEN nm_resource_events")
                    .await
                    .is_ok()
                {
                    events.availability(true);
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! { _ = pump => {}, _ = registration => {} }
        }
        events.availability(false);
        tracing::warn!(
            event = "ResourceEventListenerDisconnected",
            "资源事件监听中断，等待重连"
        );
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

#[derive(Clone)]
struct Scope {
    resource: &'static str,
    key: Option<String>,
    execution: Option<String>,
}

impl Scope {
    fn matches(&self, change: &Change, user: &UserBaseI) -> bool {
        if change.resource != self.resource
            || self.key.as_ref().is_some_and(|key| key != &change.key)
        {
            return false;
        }
        if self
            .execution
            .as_ref()
            .zip(change.execution.as_ref())
            .is_some_and(|(a, b)| a != b)
        {
            return false;
        }
        match self.resource {
            "inbox" | "discovery" | "access" => change.owner == Some(user.id),
            "dashboard" => {
                change.owner.is_none() || user.role == 1 || change.owner == Some(user.id)
            }
            "exports" | "tasks" | "monitor_rules" | "monitor_runs" | "domain_scopes" => {
                user.role == 1 || change.owner == Some(user.id)
            }
            _ => true,
        }
    }

    async fn permitted(
        &self,
        pool: &Pool,
        user: &UserBaseI,
        key: Option<&str>,
    ) -> Result<bool, ()> {
        if matches!(self.resource, "imports" | "federation" | "discovery") && user.role != 1 {
            return Ok(false);
        }
        if matches!(
            self.resource,
            "system_data"
                | "system_history"
                | "scanner_detail"
                | "scanner_diagnostics"
                | "scanner_latency"
                | "backups"
                | "backup_repository"
                | "es_restore_mode"
                | "es_backups"
                | "maintenance"
                | "statistics_cache"
                | "product_rules"
                | "syslog_status"
                | "syslog_jobs"
                | "intel_sources"
                | "intel_jobs"
                | "intel_articles"
                | "notification_deliveries"
                | "feishu_binding"
        ) && user.role != 1
        {
            return Ok(false);
        }
        if self.resource.starts_with("platform_") {
            let role = crate::open_api::console::console_role(pool, user)
                .await
                .map_err(|_| ())?;
            return Ok(matches!(role.as_str(), "admin" | "operator" | "auditor") || key.is_none());
        }
        if !matches!(
            self.resource,
            "tasks" | "reports" | "monitor_rules" | "monitor_runs" | "federation" | "discovery"
        ) {
            return Ok(true);
        }
        let key = key.or(self.key.as_deref());
        let Some(key) = key else {
            return Ok(true);
        };
        let client = pool.get().await.map_err(|_| ())?;
        let result = if self.resource == "tasks" {
            client.query_one(
                "SELECT EXISTS(SELECT 1 FROM scan_task t WHERE t.task_id=$1 AND ($2=1 OR t.user_id=$3) AND ($4::TEXT IS NULL OR EXISTS(SELECT 1 FROM scan_task_execution e WHERE e.task_id=t.id AND e.execution_id=$4)))",
                &[&key, &user.role, &user.id, &self.execution],
            ).await
        } else {
            let id = Uuid::parse_str(key).map_err(|_| ())?;
            match self.resource {
                "reports" => client.query_one(
                    "SELECT EXISTS(SELECT 1 FROM report_run r WHERE r.id=$1 AND ($2=1 OR (r.status='ready' AND ($3=ANY(r.recipient_ids) OR EXISTS(SELECT 1 FROM report_subscription s WHERE s.user_id=$3 AND s.period_type=r.period_type)))))",
                    &[&id, &user.role, &user.id],
                ).await,
                "monitor_rules" => client.query_one(
                    "SELECT EXISTS(SELECT 1 FROM target_monitor_rule WHERE id=$1 AND deleted_at IS NULL AND ($2=1 OR created_by=$3))",
                    &[&id, &user.role, &user.id],
                ).await,
                "monitor_runs" => client.query_one(
                    "SELECT EXISTS(SELECT 1 FROM target_monitor_run run JOIN target_monitor_rule rule ON rule.id=run.rule_id WHERE run.id=$1 AND rule.deleted_at IS NULL AND ($2=1 OR rule.created_by=$3))",
                    &[&id, &user.role, &user.id],
                ).await,
                "federation" => client.query_one("SELECT EXISTS(SELECT 1 FROM federation_run WHERE id=$1)", &[&id]).await,
                "discovery" => client.query_one("SELECT EXISTS(SELECT 1 FROM domain_discovery_job WHERE id=$1 AND owner_id=$2)", &[&id, &user.id]).await,
                _ => return Ok(true),
            }
        };
        result.map(|row| row.get(0)).map_err(|_| ())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    execution_id: Option<Uuid>,
    range: Option<String>,
    granularity: Option<String>,
}

fn frame(name: &str) -> web::Bytes {
    web::Bytes::from(format!("event: {name}\ndata: {{}}\n\n"))
}

struct StreamState {
    events: web::Data<ResourceEvents>,
    receiver: broadcast::Receiver<Change>,
    pool: web::Data<Pool>,
    scope: Scope,
    user: UserBaseI,
    session: String,
    query_path: String,
    heartbeat: tokio::time::Interval,
    next_change: tokio::time::Instant,
    snapshot: Option<tokio::sync::watch::Receiver<Option<crate::system_resources::SystemResource>>>,
    systems: Option<web::Data<crate::system_resources::Systems>>,
    snapshot_pending: bool,
    history: Option<LiveHistory>,
    history_tick: tokio::time::Interval,
    history_frames: VecDeque<web::Bytes>,
    ready: bool,
    done: bool,
    _lease: Lease,
    _active: ActiveResource,
}

async fn observe(
    req: HttpRequest,
    pool: web::Data<Pool>,
    events: web::Data<ResourceEvents>,
    user: UserBaseI,
    session: UserSession,
    options: web::Query<Options>,
    cache: Option<web::Data<crate::system_resource_cache::SystemResourceCache>>,
    systems: Option<web::Data<crate::system_resources::Systems>>,
) -> HttpResponse {
    let template = req.match_pattern().unwrap_or_default();
    let Some((_, resource)) = ROUTES
        .iter()
        .find(|(path, _)| registered_path(path) == template)
    else {
        return HttpResponse::NotFound().finish();
    };
    let key = match req.match_info().get("id") {
        Some(id) => match Uuid::parse_str(id) {
            Ok(id) => Some(id.to_string()),
            Err(_) => return HttpResponse::BadRequest().finish(),
        },
        None => None,
    };
    if options.execution_id.is_some() && *resource != "tasks" {
        return HttpResponse::BadRequest().finish();
    }
    let options = options.into_inner();
    let history = match options.range {
        Some(range) if *resource == "system_history" => {
            match LiveHistory::new(
                &range,
                options.granularity,
                template == "/api/data/database-size-history/events",
            ) {
                Ok(history) => Some(history),
                Err(message) => {
                    return HttpResponse::BadRequest()
                        .json(serde_json::json!({ "message": message }));
                }
            }
        }
        None if options.granularity.is_none() => None,
        _ => return HttpResponse::BadRequest().finish(),
    };
    let scope = Scope {
        resource,
        key,
        execution: options.execution_id.map(|id| id.to_string()),
    };
    // Subscribe before checking visibility and before emitting ready.
    let receiver = events.sender.subscribe();
    match scope.permitted(&pool, &user, None).await {
        Ok(true) => {}
        Ok(false) => return HttpResponse::Forbidden().finish(),
        Err(()) => return HttpResponse::ServiceUnavailable().finish(),
    }
    if *resource != "system_data" && !events.online.load(Ordering::Acquire) {
        return HttpResponse::ServiceUnavailable().finish();
    }
    let Some(lease) = events.admit(&session.session).await else {
        return HttpResponse::TooManyRequests()
            .insert_header(("Retry-After", "30"))
            .finish();
    };
    let snapshot = if *resource == "system_data" {
        let (Some(cache), Some(_)) = (&cache, &systems) else {
            return HttpResponse::ServiceUnavailable().finish();
        };
        Some(cache.subscribe())
    } else {
        None
    };
    *events
        .active
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(resource)
        .or_default() += 1;
    let active = ActiveResource {
        resource,
        active: events.active.clone(),
    };
    let mut history_tick = tokio::time::interval(Duration::from_secs(60));
    history_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let state = StreamState {
        _active: active,
        snapshot_pending: snapshot.is_some(),
        history,
        history_tick,
        history_frames: VecDeque::new(),
        snapshot,
        systems,
        events,
        receiver,
        pool,
        scope,
        user,
        session: session.session,
        query_path: query_path(req.path()).unwrap_or_default().into(),
        heartbeat: tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(15),
            Duration::from_secs(15),
        ),
        next_change: tokio::time::Instant::now(),
        ready: false,
        done: false,
        _lease: lease,
    };
    let stream = futures_util::stream::unfold(state, |mut state| async move {
        if state.done {
            return None;
        }
        if !state.ready {
            state.ready = true;
            return Some((Ok::<_, actix_web::Error>(frame("ready")), state));
        }
        loop {
            if state.snapshot_pending {
                state.snapshot_pending = false;
                if let (Some(snapshot), Some(systems)) = (&mut state.snapshot, &state.systems) {
                    let status_item: Vec<_> =
                        snapshot.borrow_and_update().clone().into_iter().collect();
                    let value = crate::system_resources::SystemStatusJson {
                        total_c: status_item.len() as i32,
                        status_item,
                        system_info: crate::system_resources::SystemDetails::new(systems.get_ref()),
                    };
                    let json = serde_json::to_string(&value).unwrap_or_else(|_| "{}".into());
                    return Some((
                        Ok(web::Bytes::from(format!(
                            "event: snapshot\ndata: {json}\n\n"
                        ))),
                        state,
                    ));
                }
            }
            tokio::select! {
                biased;
                Ok(()) = state._lease.probes.changed() => {
                    return Some((Ok(web::Bytes::from_static(b": probe\n\n")), state));
                }
                _ = state.heartbeat.tick() => {
                    let login = LoginToken { pool: state.pool.get_ref().clone() };
                    let check = state._lease.heartbeat_check();
                    let result = check.get_or_init(|| async {
                        login.check_token(&state.session, true).await.map_err(|_| ())
                    }).await;
                    let name = match result {
                        Ok(SessionCheck::Valid(auth)) => {
                            let allowed = auth.access.allows_route(&Method::GET, &state.query_path);
                            state.user = auth.user.clone();
                            if !allowed { "forbidden" }
                            else { match state.scope.permitted(&state.pool, &state.user, None).await {
                                Ok(true)=>"heartbeat", Ok(false)=>"forbidden", Err(())=>"unavailable",
                            }}
                        },
                        Ok(SessionCheck::Rejected(_)) => "unauthorized",
                        Err(_) => "unavailable",
                    };
                    state.done = name != "heartbeat";
                    return Some((Ok(frame(name)),state));
                }
                _ = std::future::ready(()), if !state.history_frames.is_empty() => {
                    if let Some(chunk) = state.history_frames.pop_front() {
                        return Some((Ok(chunk), state));
                    }
                }
                _ = state.history_tick.tick(), if state.history.is_some() => {
                    if let Some(history) = &mut state.history {
                        match tokio::time::timeout(Duration::from_secs(8), history.frames(&state.pool, chrono::Utc::now().timestamp())).await {
                            Ok(Ok(frames)) => state.history_frames = frames,
                            // Retry through normal SSE reconnection and the existing HTTP fallback.
                            _ => {state.done = true; return Some((Ok(frame("unavailable")), state));}
                        }
                    }
                }
                changed = async {
                    match &mut state.snapshot {
                        Some(receiver) => receiver.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if changed.is_err() {state.done=true; return Some((Ok(frame("unavailable")),state));}
                    state.snapshot_pending = true;
                }
                change = state.receiver.recv() => {
                    let change = match change {
                        Ok(change) => change,
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            if let Some(history) = &mut state.history {
                                history.resync();
                                continue;
                            }
                            return Some((Ok(frame("resync_required")),state));
                        },
                        Err(broadcast::error::RecvError::Closed) => {state.done=true; return Some((Ok(frame("unavailable")),state));},
                    };
                    if change.resource == "*" {
                        if state.snapshot.is_some() { continue; }
                        let online = state.events.online.load(Ordering::Acquire);
                        if let Some(history) = &mut state.history && online {
                            history.resync();
                            continue;
                        }
                        let name = if online { "resync_required" } else { state.done=true; "unavailable" };
                        return Some((Ok(frame(name)),state));
                    }
                    if !state.scope.matches(&change, &state.user) { continue; }
                    if let Some(history) = &mut state.history {
                        history.changed(change.sample_times);
                        continue;
                    }
                    if state.scope.resource.starts_with("platform_") && change.owner != Some(state.user.id) {
                        match state.scope.permitted(&state.pool, &state.user, Some(&change.key)).await {
                            Ok(true) => {}, Ok(false) => continue,
                            Err(()) => {state.done=true; return Some((Ok(frame("unavailable")),state));}
                        }
                    }
                    // A report collection must not reveal unpublished/unsubscribed reports.
                    if state.scope.resource == "reports" && state.user.role != 1 {
                        match state.scope.permitted(&state.pool, &state.user, Some(&change.key)).await {
                            Ok(true)=>{}, Ok(false)=>continue,
                            Err(())=>{state.done=true; return Some((Ok(frame("unavailable")),state));},
                        }
                    }
                    // Changes are invalidations, so a burst needs only one query.
                    // Bound wire traffic and avoid replaying a backlog of stale hints.
                    tokio::time::sleep_until(state.next_change).await;
                    let mut resync = false;
                    for _ in 0..512 {
                        match state.receiver.try_recv() {
                            Ok(change) => resync |= change.resource == "*",
                            Err(broadcast::error::TryRecvError::Lagged(_)) => resync = true,
                            Err(_) => break,
                        }
                    }
                    if !state.events.online.load(Ordering::Acquire) {
                        state.done = true;
                        return Some((Ok(frame("unavailable")),state));
                    }
                    state.next_change = tokio::time::Instant::now() + Duration::from_secs(1);
                    return Some((Ok(frame(if resync {"resync_required"} else {"changed"})),state));
                }
            }
        }
    });
    HttpResponse::Ok()
        .insert_header(("Content-Type", "text/event-stream"))
        .insert_header(("Cache-Control", "no-cache, no-store, no-transform"))
        .insert_header(("X-Accel-Buffering", "no"))
        .streaming(stream)
}

fn registered_path(path: &str) -> String {
    // Scanner ingestion reserves /api/scanner/diagnostics/events (POST).
    // Constrain IDs at resource matching time so a GET-only stream cannot shadow it.
    if path.starts_with("/api/scanner/{id}/") {
        path.replace("{id}", "{id:[0-9a-fA-F-]{36}}")
    } else {
        path.into()
    }
}

pub(crate) fn configure(cfg: &mut web::ServiceConfig) {
    for (path, _) in ROUTES {
        cfg.route(&registered_path(path), web::get().to(observe));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(id: i32, role: i32) -> UserBaseI {
        UserBaseI {
            id,
            role,
            username: format!("user-{id}"),
            email: None,
            limit_login: false,
            enable_2fa: false,
        }
    }

    fn history_payload(chunk: &[u8]) -> serde_json::Value {
        let json = std::str::from_utf8(chunk)
            .unwrap()
            .strip_prefix("event: snapshot\ndata: ")
            .unwrap();
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn resources_owners_and_executions_are_filtered_before_delivery() {
        let scope = Scope {
            resource: "tasks",
            key: Some("task-a".into()),
            execution: Some("execution-a".into()),
        };
        let mut change = Change {
            resource: "tasks".into(),
            key: "task-a".into(),
            owner: Some(2),
            execution: Some("execution-a".into()),
            sample_times: None,
        };
        assert!(!scope.matches(&change, &user(1, 2)));
        assert!(scope.matches(&change, &user(2, 2)));
        assert!(scope.matches(&change, &user(1, 1)));
        change.execution = Some("execution-b".into());
        assert!(!scope.matches(&change, &user(1, 1)));
        change.execution = None;
        assert!(
            scope.matches(&change, &user(1, 1)),
            "task-level changes invalidate any selected execution"
        );
        change.resource = "exports".into();
        assert!(!scope.matches(&change, &user(1, 1)));
        let inbox = Scope {
            resource: "inbox",
            key: None,
            execution: None,
        };
        change.resource = "inbox".into();
        assert!(
            !inbox.matches(&change, &user(1, 1)),
            "administrators still observe only their own inbox"
        );
    }

    #[test]
    fn monitor_streams_match_only_the_requested_rule_or_run_and_visible_owner() {
        for resource in ["monitor_rules", "monitor_runs"] {
            let scope = Scope {
                resource,
                key: Some("selected".into()),
                execution: None,
            };
            let mut change = Change {
                resource: resource.into(),
                key: "selected".into(),
                owner: Some(2),
                execution: None,
                sample_times: None,
            };
            assert!(scope.matches(&change, &user(2, 2)));
            assert!(!scope.matches(&change, &user(3, 2)));
            assert!(scope.matches(&change, &user(3, 1)));
            change.key = "other-resource".into();
            assert!(!scope.matches(&change, &user(2, 1)));
        }
    }

    #[actix_web::test]
    #[ignore = "requires disposable REALTIME_TEST_DATABASE_URL"]
    async fn scanner_heartbeats_use_presence_sampling_and_admin_changes_notify() {
        use actix_web::{App, test};
        use deadpool_postgres::Manager;

        let mut config: tokio_postgres::Config = std::env::var("REALTIME_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let schema = format!("heartbeat_{}", Uuid::new_v4().simple());
        config.options(format!("-c search_path={schema}"));
        let pool = Pool::builder(Manager::new(config.clone(), tokio_postgres::NoTls))
            .max_size(4)
            .build()
            .unwrap();
        let client = pool.get().await.unwrap();
        client
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        for migration in [
            include_str!("../source/database/init.sql"),
            include_str!("../source/database/migrate_scanner_diagnostics.sql"),
            include_str!("../source/database/migrate_resource_events.sql"),
        ] {
            client.batch_execute(migration).await.unwrap();
        }

        let scanner_id = Uuid::new_v4().to_string();
        let token = "fixture-scanner-token";
        let pepper = "fixture-pepper-for-scanner-heartbeat";
        let token_hash = crate::identity::hash_scanner_token(token, pepper).unwrap();
        client.execute("INSERT INTO scanner_info(scanner_id,create_user,is_enable,runtime_token_hash) VALUES($1,1,true,$2)", &[&scanner_id,&token_hash]).await.unwrap();
        let events = ResourceEvents::new(RuntimeConfig::new(SseLimits::default(), 1));
        let listener = tokio::spawn(listen_connection(config, events.clone()));
        tokio::time::timeout(Duration::from_secs(5), async {
            while !events.online.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let (latency_history, _receiver) = crate::scanner_latency::ScannerLatencyHistory::channel();
        let maintenance = crate::system_maintenance::SystemMaintenanceState::from_database(&pool)
            .await
            .unwrap();
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .app_data(web::Data::new(crate::config::SecurityConfig {
                    scanner_token_pepper: pepper.into(),
                }))
                .app_data(web::Data::new(latency_history))
                .app_data(web::Data::new(maintenance))
                .service(crate::handlers::task::scanner_heartbeat_handler),
        )
        .await;
        let mut heartbeat = serde_json::json!({
            "scanner_id": scanner_id, "scanner_version": "fixture", "state": "idle",
            "system": {"os_name":"Linux","os_version":"test","cpu_model":"test","cpu_cores":2,"ram_total_mb":512,"uptime_seconds":30},
            "diagnostic_health": {"status":"healthy","accepting_tasks":true,"dropped_events":3},
            "config_state": {"supported_schema_versions":[1],"applied_revision":1,"status":"applied"}
        });
        let request = |body: &serde_json::Value| {
            test::TestRequest::post()
                .uri("/api/scanner/heartbeat")
                .insert_header(("Authorization", format!("Bearer {token}")))
                .set_json(body)
                .to_request()
        };
        let mut changes = events.sender.subscribe();
        let response = test::call_service(&app, request(&heartbeat)).await;
        let status = response.status();
        assert_eq!(status, 200, "{:?}", test::read_body(response).await);
        let state = client.query_one("SELECT diagnostic_dropped_events, config_status, applied_config_revision FROM scanner_info WHERE scanner_id=$1", &[&scanner_id]).await.unwrap();
        assert_eq!(state.get::<_, i64>("diagnostic_dropped_events"), 3);
        assert_eq!(state.get::<_, String>("config_status"), "applied");
        assert_eq!(state.get::<_, i64>("applied_config_revision"), 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), changes.recv())
                .await
                .is_err()
        );
        client.execute(
            "INSERT INTO scanner_outage(scanner_id, last_seen_at) VALUES ($1, NOW() - INTERVAL '10 minutes')",
            &[&scanner_id],
        ).await.unwrap();
        for _ in 0..3 {
            let change = tokio::time::timeout(Duration::from_secs(2), changes.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(change.key, scanner_id);
        }

        heartbeat["system"]["uptime_seconds"] = 60.into();
        heartbeat["state"] = "scanning".into();
        heartbeat.as_object_mut().unwrap().remove("config_state");
        assert_eq!(
            test::call_service(&app, request(&heartbeat)).await.status(),
            200
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(150), changes.recv())
                .await
                .is_err()
        );
        let status = client
            .query_one(
                "SELECT s.uptime, s.config_status, s.runtime_state, o.recovered_at IS NOT NULL AS recovered \
                 FROM scanner_info s JOIN scanner_outage o USING (scanner_id) WHERE scanner_id=$1",
                &[&scanner_id],
            )
            .await
            .unwrap();
        assert_eq!(status.get::<_, i32>("uptime"), 60);
        assert_eq!(status.get::<_, String>("config_status"), "applied");
        assert_eq!(status.get::<_, String>("runtime_state"), "scanning");
        assert!(status.get::<_, bool>("recovered"));

        client
            .execute(
                "UPDATE scanner_info SET name='renamed scanner' WHERE scanner_id=$1",
                &[&scanner_id],
            )
            .await
            .unwrap();
        let mut notified = std::collections::BTreeSet::new();
        for _ in 0..3 {
            let change = tokio::time::timeout(Duration::from_secs(2), changes.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(change.key, scanner_id);
            notified.insert(change.resource);
        }
        assert_eq!(
            notified,
            ["dashboard", "scanner_detail", "scanners"]
                .map(str::to_owned)
                .into()
        );

        events.active.lock().unwrap().insert("scanners", 1);
        let sampler = tokio::spawn(sample_presence(pool.clone(), events.clone()));
        for _ in 0..3 {
            tokio::time::timeout(Duration::from_secs(2), changes.recv())
                .await
                .unwrap()
                .unwrap();
        }
        heartbeat["state"] = "idle".into();
        assert_eq!(
            test::call_service(&app, request(&heartbeat)).await.status(),
            200
        );
        let sampled = tokio::time::timeout(Duration::from_secs(7), changes.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sampled.key, scanner_id);
        sampler.abort();
        listener.abort();
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }

    #[actix_web::test]
    #[ignore = "requires disposable REALTIME_TEST_DATABASE_URL"]
    async fn postgres_commit_rollback_resource_visibility_and_http_stream() {
        use actix_web::{App, body::MessageBody, cookie::Cookie, test};
        use deadpool_postgres::Manager;
        let mut config: tokio_postgres::Config = std::env::var("REALTIME_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let schema = format!("realtime_{}", Uuid::new_v4().simple());
        config.options(format!("-c search_path={schema} -c timezone=UTC"));
        let pool = Pool::builder(Manager::new(config.clone(), tokio_postgres::NoTls))
            .max_size(4)
            .build()
            .unwrap();
        let mut client = pool.get().await.unwrap();
        client
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        client
            .batch_execute(include_str!("../source/database/init.sql"))
            .await
            .unwrap();
        for migration in [
            include_str!("../source/database/migrate_data_import.sql"),
            include_str!("../source/database/migrate_data_export.sql"),
            include_str!("../source/database/migrate_federation.sql"),
            include_str!("../source/database/migrate_target_monitor.sql"),
            include_str!("../source/database/migrate_open_api.sql"),
            include_str!("../source/database/migrate_threat_intel.sql"),
            include_str!("../source/database/migrate_syslog.sql"),
            include_str!("../source/database/migrate_syslog_backfill.sql"),
            include_str!("../source/database/migrate_resource_events.sql"),
            include_str!("../source/database/migrate_resource_events.sql"),
        ] {
            client.batch_execute(migration).await.unwrap();
        }
        let owner: i32 = client.query_one("INSERT INTO users(username,password,role) VALUES('observer','unused',2) RETURNING id", &[]).await.unwrap().get(0);
        let other: i32 = client
            .query_one(
                "INSERT INTO users(username,password,role) VALUES('other','unused',2) RETURNING id",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        use crate::runtime_config::{RuntimeSettings, RuntimeSettingsBootstrap};
        let settings = RuntimeSettings::load(
            &pool,
            RuntimeSettingsBootstrap {
                requests: Default::default(),
                monitor: Default::default(),
                automatic_target: Default::default(),
                dns_follow_up: Default::default(),
                dns_resolvers: Default::default(),
                analytics_snapshot: Default::default(),
                report_mail: Default::default(),
            },
        )
        .await
        .unwrap();
        let events = ResourceEvents::new(settings.sse.clone());
        let listener = tokio::spawn(listen_connection(config, events.clone()));
        tokio::time::timeout(Duration::from_secs(5), async {
            while !events.online.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let mut receiver = events.sender.subscribe();
        let export_id = Uuid::new_v4();
        let tx = client.transaction().await.unwrap();
        tx.execute("INSERT INTO data_export_task(id,created_by,scope_type,scope_id,query,filter,scope,fields) VALUES($1,$2,'user',$2,'','{}','all','[]')", &[&export_id,&owner]).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), receiver.recv())
                .await
                .is_err()
        );
        tx.rollback().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), receiver.recv())
                .await
                .is_err()
        );
        client.execute("INSERT INTO data_export_task(id,created_by,scope_type,scope_id,query,filter,scope,fields) VALUES($1,$2,'user',$2,'','{}','all','[]')", &[&export_id,&owner]).await.unwrap();
        let change = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(change.resource, "exports");
        assert_eq!(change.key, export_id.to_string());
        assert_eq!(change.owner, Some(owner));
        let scope = Scope {
            resource: "exports",
            key: None,
            execution: None,
        };
        assert!(scope.matches(&change, &user(owner, 2)));
        assert!(!scope.matches(&change, &user(other, 2)));

        let task_id = Uuid::new_v4().to_string();
        let task: i32 = client.query_one("INSERT INTO scan_task(user_id,task_id,task_initiator,task_target) VALUES($1,$2,'fixture',ARRAY['192.0.2.1'::INET]) RETURNING id", &[&owner,&task_id]).await.unwrap().get(0);
        let execution = Uuid::new_v4().to_string();
        client
            .execute(
                "INSERT INTO scan_task_execution(task_id,execution_id) VALUES($1,$2)",
                &[&task, &execution],
            )
            .await
            .unwrap();
        let scope = Scope {
            resource: "tasks",
            key: Some(task_id.clone()),
            execution: Some(execution),
        };
        assert!(scope.permitted(&pool, &user(owner, 2), None).await.unwrap());
        assert!(!scope.permitted(&pool, &user(other, 2), None).await.unwrap());

        let token = Uuid::new_v4().to_string();
        client.execute("INSERT INTO session(user_id,token,csrf_token,totp_verify_successful) VALUES($1,$2,$2,TRUE)", &[&owner,&token]).await.unwrap();
        let web_events = web::Data::new(events.clone());
        let web_pool = web::Data::new(pool.clone());
        let cache = crate::system_resource_cache::SystemResourceCache::new();
        let systems = crate::system_resources::Systems::new().unwrap();
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(cache.clone()))
                .app_data(web::Data::new(systems.clone()))
                .app_data(web_events)
                .app_data(web_pool)
                .wrap(crate::middlewares::smiddleware::AuthMiddleware)
                .configure(configure)
                .configure(crate::target_monitor::configure)
                .service(crate::handlers::system_maintenance::get_maintenance_status),
        )
        .await;
        let unauthorized = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/data-export/tasks/events")
                .to_request(),
        )
        .await;
        assert_eq!(unauthorized.status(), 401);
        let forbidden = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/data-import/tasks/events")
                .cookie(Cookie::new("session", token.clone()))
                .to_request(),
        )
        .await;
        assert_eq!(forbidden.status(), 403);
        let foreign_token = Uuid::new_v4().to_string();
        client.execute("INSERT INTO session(user_id,token,csrf_token,totp_verify_successful) VALUES($1,$2,$2,TRUE)", &[&other,&foreign_token]).await.unwrap();
        let forbidden = test::call_service(
            &app,
            test::TestRequest::get()
                .uri(&format!("/api/task/{task_id}/events"))
                .cookie(Cookie::new("session", foreign_token.clone()))
                .to_request(),
        )
        .await;
        assert_eq!(forbidden.status(), 403);
        // Collection route must resolve as an event stream, not as a UUID detail.
        let response = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/data-export/tasks/events")
                .cookie(Cookie::new("session", token.clone()))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "text/event-stream"
        );
        let mut body = Box::pin(response.into_body());
        let ready = futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ready, frame("ready"));
        client
            .execute(
                "UPDATE data_export_task SET exported_rows=7 WHERE id=$1",
                &[&export_id],
            )
            .await
            .unwrap();
        let changed = tokio::time::timeout(
            Duration::from_secs(2),
            futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx)),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(changed, frame("changed"));
        // Monitoring uses rule/run resources, not a global topic subscription.
        let rule_id = Uuid::new_v4();
        let foreign_rule = Uuid::new_v4();
        client.execute("INSERT INTO target_monitor_rule(id,name,created_by,recipient_ids,targets) VALUES($1,'own rule',$2,ARRAY[$3::INTEGER],ARRAY['192.0.2.1']),($4,'other rule',$3,'{}'::INTEGER[],ARRAY['192.0.2.2'])", &[&rule_id,&owner,&other,&foreign_rule]).await.unwrap();
        let run_id = Uuid::new_v4();
        client
            .execute(
                "INSERT INTO target_monitor_run(id,rule_id,status) VALUES($1,$2,'running')",
                &[&run_id, &rule_id],
            )
            .await
            .unwrap();
        for (resource, key) in [("monitor_rules", rule_id), ("monitor_runs", run_id)] {
            let scope = Scope {
                resource,
                key: Some(key.to_string()),
                execution: None,
            };
            assert!(scope.permitted(&pool, &user(owner, 2), None).await.unwrap());
            assert!(
                !scope.permitted(&pool, &user(other, 2), None).await.unwrap(),
                "notification recipients cannot read the rule"
            );
            assert!(scope.permitted(&pool, &user(other, 1), None).await.unwrap());
        }
        for path in [
            format!("/api/target-monitor/rules/{foreign_rule}/runs/events"),
            format!("/api/target-monitor/runs/{run_id}/changes/events"),
        ] {
            // The second path belongs to owner, so authenticate the other user.
            let cookie = if path.contains(&foreign_rule.to_string()) {
                token.clone()
            } else {
                foreign_token.clone()
            };
            let denied = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri(&path)
                    .cookie(Cookie::new("session", cookie))
                    .to_request(),
            )
            .await;
            assert_eq!(denied.status(), 403);
        }
        let mut monitoring = Vec::new();
        for path in [
            "/api/target-monitor/rules/events".to_string(),
            "/api/target-monitor/changes/events".to_string(),
            format!("/api/target-monitor/rules/{rule_id}/runs/events"),
            format!("/api/target-monitor/runs/{run_id}/changes/events"),
        ] {
            let response = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri(&path)
                    .cookie(Cookie::new("session", token.clone()))
                    .to_request(),
            )
            .await;
            assert_eq!(response.status(), 200, "{path}");
            let mut stream = Box::pin(response.into_body());
            assert_eq!(
                futures_util::future::poll_fn(|cx| stream.as_mut().poll_next(cx))
                    .await
                    .unwrap()
                    .unwrap(),
                frame("ready")
            );
            monitoring.push(stream);
        }
        // A different owner's rule must never reach this user's collection.
        client
            .execute(
                "UPDATE target_monitor_rule SET enabled=FALSE WHERE id=$1",
                &[&foreign_rule],
            )
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                futures_util::future::poll_fn(|cx| monitoring[0].as_mut().poll_next(cx))
            )
            .await
            .is_err()
        );
        let mut notifications = events.sender.subscribe();
        // Drain earlier commits before asserting that a rolled-back run is silent.
        let barrier = Uuid::new_v4().to_string();
        let payload = serde_json::json!({"resource":"test_barrier","key":barrier,"owner":null,"execution":null}).to_string();
        client
            .query_one("SELECT pg_notify('nm_resource_events',$1)", &[&payload])
            .await
            .unwrap();
        loop {
            let change = tokio::time::timeout(Duration::from_secs(2), notifications.recv())
                .await
                .unwrap()
                .unwrap();
            if change.resource == "test_barrier" && change.key == barrier {
                break;
            }
        }
        let tx = client.transaction().await.unwrap();
        tx.execute(
            "UPDATE target_monitor_run SET status='succeeded' WHERE id=$1",
            &[&run_id],
        )
        .await
        .unwrap();
        tx.rollback().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), notifications.recv())
                .await
                .is_err()
        );
        let tx = client.transaction().await.unwrap();
        tx.execute("INSERT INTO target_monitor_change(id,run_id,rule_id,kind,severity,target) VALUES($1,$2,$3,'port_opened','warning','192.0.2.1')",&[&Uuid::new_v4(),&run_id,&rule_id]).await.unwrap();
        tx.execute("UPDATE target_monitor_run SET status='succeeded',change_count=1,finished_at=NOW() WHERE id=$1",&[&run_id]).await.unwrap();
        tx.commit().await.unwrap();
        let mut notified_resources = std::collections::HashSet::new();
        for _ in 0..2 {
            let notification = tokio::time::timeout(Duration::from_secs(2), notifications.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(notification.owner, Some(owner));
            notified_resources.insert(notification.resource);
        }
        assert_eq!(
            notified_resources,
            std::collections::HashSet::from([
                "monitor_rules".to_string(),
                "monitor_runs".to_string()
            ])
        );
        for stream in &mut monitoring {
            let changed = tokio::time::timeout(
                Duration::from_secs(2),
                futures_util::future::poll_fn(|cx| stream.as_mut().poll_next(cx)),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            assert_eq!(changed, frame("changed"));
        }
        let detail: serde_json::Value = test::call_and_read_body_json(
            &app,
            test::TestRequest::get()
                .uri(&format!("/api/target-monitor/runs/{run_id}/changes"))
                .cookie(Cookie::new("session", token.clone()))
                .to_request(),
        )
        .await;
        assert_eq!(detail["data"]["run"]["status"], "succeeded");
        assert_eq!(detail["data"]["items"].as_array().unwrap().len(), 1);
        client
            .execute(
                "UPDATE target_monitor_rule SET deleted_at=NOW() WHERE id=$1",
                &[&rule_id],
            )
            .await
            .unwrap();
        let run_scope = Scope {
            resource: "monitor_runs",
            key: Some(run_id.to_string()),
            execution: None,
        };
        assert!(
            !run_scope
                .permitted(&pool, &user(owner, 2), None)
                .await
                .unwrap()
        );
        drop(monitoring);
        client
            .execute(
                "UPDATE session SET is_enable=FALSE WHERE token=$1",
                &[&token],
            )
            .await
            .unwrap();
        let expired = tokio::time::timeout(
            Duration::from_secs(20),
            futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx)),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(expired, frame("unauthorized"));
        assert!(
            futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx))
                .await
                .is_none()
        );
        drop(body);
        assert_eq!(events.connections.lock().unwrap().total, 0);
        // Every added stream retains the GET's admin boundary, including snapshot data.
        for (path, resource) in ROUTES {
            if matches!(
                *resource,
                "system_data"
                    | "system_history"
                    | "scanner_detail"
                    | "scanner_diagnostics"
                    | "scanner_latency"
                    | "backups"
                    | "backup_repository"
                    | "maintenance"
                    | "statistics_cache"
                    | "product_rules"
                    | "syslog_status"
                    | "syslog_jobs"
                    | "intel_sources"
                    | "intel_jobs"
                    | "intel_articles"
                    | "notification_deliveries"
                    | "feishu_binding"
            ) {
                let path = path.replace("{id}", &Uuid::new_v4().to_string());
                let denied = test::call_service(
                    &app,
                    test::TestRequest::get()
                        .uri(&path)
                        .cookie(Cookie::new("session", foreign_token.clone()))
                        .to_request(),
                )
                .await;
                assert_eq!(denied.status(), 403, "{path}");
            }
        }
        client
            .execute("UPDATE users SET role=1 WHERE id=$1", &[&other])
            .await
            .unwrap();
        let response = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/data/system-data/events")
                .cookie(Cookie::new("session", foreign_token.clone()))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), 200);
        let mut snapshots = Box::pin(response.into_body());
        assert_eq!(
            futures_util::future::poll_fn(|cx| snapshots.as_mut().poll_next(cx))
                .await
                .unwrap()
                .unwrap(),
            frame("ready")
        );
        let initial = futures_util::future::poll_fn(|cx| snapshots.as_mut().poll_next(cx))
            .await
            .unwrap()
            .unwrap();
        assert!(
            std::str::from_utf8(&initial)
                .unwrap()
                .starts_with("event: snapshot\ndata: {")
        );
        assert!(
            std::str::from_utf8(&initial)
                .unwrap()
                .contains("\"status_item\":[]")
        );
        let sample = crate::system_resources::SystemResource {
            server_run_time: 1,
            cpu: crate::system_resources::SystemCPU::new(systems.sys.clone()),
            ram: crate::system_resources::SystemRAM::new(systems.sys.clone()),
            disk: crate::system_resources::SystemDisk::new(systems.disk.clone()),
            network: crate::system_resources::SystemNetwork::new(systems.network.clone()),
            db_postgresql: crate::system_resources::DbResource::default(),
            create_at: Some(123),
        };
        cache.record(sample);
        let updated = tokio::time::timeout(
            Duration::from_secs(2),
            futures_util::future::poll_fn(|cx| snapshots.as_mut().poll_next(cx)),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let data = std::str::from_utf8(&updated)
            .unwrap()
            .strip_prefix("event: snapshot\ndata: ")
            .unwrap()
            .trim();
        let value: serde_json::Value = serde_json::from_str(data).unwrap();
        assert_eq!(value["status_item"][0]["create_at"], 123);
        assert_eq!(value["total_c"], 1);
        drop(snapshots);
        assert!(events.active.lock().unwrap().is_empty());
        // Both authorized trend endpoints send a real initial data window.
        let end = chrono::Utc::now().timestamp().div_euclid(60) * 60;
        let oldest = end - 1_800;
        let sample_time = end - 120;
        let sample_id: i32 = client.query_one(
            "INSERT INTO system_status(create_time,cpu,db_postgresql) VALUES($1,'{\"cpu_usage\":60}','{\"db_library_size\":512}') RETURNING id",
            &[&sample_time],
        ).await.unwrap().get(0);
        for (path, metric, expected) in [
            (
                "/api/data/system-resource-history/events",
                "cpu_avg",
                serde_json::json!(60.0),
            ),
            (
                "/api/data/database-size-history/events",
                "database_size",
                serde_json::json!(512),
            ),
        ] {
            let response = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri(&format!("{path}?range=30m&granularity=1m"))
                    .cookie(Cookie::new("session", foreign_token.clone()))
                    .to_request(),
            )
            .await;
            assert_eq!(response.status(), 200);
            let mut body = Box::pin(response.into_body());
            let ready = futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ready, frame("ready"));
            let chunk = futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx))
                .await
                .unwrap()
                .unwrap();
            let initial = history_payload(&chunk);
            assert_eq!(initial["replace"], true);
            assert_eq!(initial["meta"]["granularity"], "1m");
            let point = initial["points"]
                .as_array()
                .unwrap()
                .iter()
                .find(|point| point["timestamp_ms"] == sample_time * 1_000)
                .unwrap();
            assert_eq!(point[metric], expected);
        }

        client
            .execute(
                "INSERT INTO system_status(create_time,cpu,db_postgresql) VALUES
                ($1,'{\"cpu_usage\":90}','{\"db_library_size\":100}'),
                ($2,'{\"cpu_usage\":20}','{\"db_library_size\":200}')",
                &[&(oldest + 3), &(oldest + 25)],
            )
            .await
            .unwrap();
        let mut resource = LiveHistory::new("30m", Some("1m".into()), false).unwrap();
        let mut database = LiveHistory::new("30m", Some("1m".into()), true).unwrap();
        for history in [&mut resource, &mut database] {
            let initial = history.frames(&pool, end).await.unwrap();
            assert_eq!(history_payload(&initial[0])["meta"]["point_count"], 30);
        }
        let mut changes = events.sender.subscribe();
        let moved_time = sample_time + 60;
        client
            .execute(
                "UPDATE system_status SET create_time=$1 WHERE id=$2",
                &[&moved_time, &sample_id],
            )
            .await
            .unwrap();
        let change = tokio::time::timeout(Duration::from_secs(2), changes.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(change.sample_times, Some(vec![sample_time, moved_time]));

        for (mut history, database) in [(resource, false), (database, true)] {
            history.changed(change.sample_times.clone());
            let delta = history.frames(&pool, end + 10).await.unwrap();
            let delta = history_payload(&delta[0]);
            assert_eq!(delta["replace"], false);
            let points = delta["points"].as_array().unwrap();
            assert_eq!(
                points.len(),
                4,
                "only the boundary and moved sample buckets"
            );
            assert_eq!(points[0]["sample_count"], 1, "one old sample expired");
            assert_eq!(points[1]["sample_count"], 0, "old bucket is cleared");
            assert_eq!(points[2]["sample_count"], 1, "new bucket has the sample");
            assert_eq!(points[3]["sample_count"], 0, "new empty time bucket");
            if database {
                assert_eq!(points[0]["database_size"], 200);
                assert_eq!(points[2]["database_size"], 512);
            } else {
                assert_eq!(points[0]["cpu_avg"], 20.0);
                assert_eq!(points[0]["cpu_max"], 20.0);
                assert_eq!(points[2]["cpu_avg"], 60.0);
            }
            history.resync();
            let reset = history.frames(&pool, end + 10).await.unwrap();
            assert_eq!(history_payload(&reset[0])["replace"], true);
        }
        client
            .batch_execute("TRUNCATE system_status")
            .await
            .unwrap();
        let reset = tokio::time::timeout(Duration::from_secs(2), changes.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reset.resource, "system_history");
        assert_eq!(reset.sample_times, None);

        // A single row fans out to its real collection/detail queries, after commit.
        let mut notifications = events.sender.subscribe();
        client
            .execute(
                "INSERT INTO scanner_info(scanner_id,name,create_user) VALUES($1,'sse scanner',$2)",
                &[&Uuid::new_v4().to_string(), &other],
            )
            .await
            .unwrap();
        let mut resources = std::collections::HashSet::new();
        while resources.len() < 3 {
            let change = tokio::time::timeout(Duration::from_secs(2), notifications.recv())
                .await
                .unwrap()
                .unwrap();
            if ["scanners", "scanner_detail", "dashboard"].contains(&change.resource.as_str()) {
                resources.insert(change.resource);
            }
        }
        assert_eq!(resources.len(), 3);
        let mut notifications = events.sender.subscribe();
        client.execute("INSERT INTO api_client(client_id,owner_user_id,name,kind,purpose,policy,requested_policy) VALUES($1,$2,'test app','personal','fixture','{}','{}')", &[&Uuid::new_v4(), &owner]).await.unwrap();
        let change = tokio::time::timeout(Duration::from_secs(2), notifications.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(change.resource, "platform_overview");
        assert_eq!(change.owner, Some(owner));
        // Exercise newly observed state tables, including both platform ownership joins.
        for (sql, resource) in [
            ("INSERT INTO system_status DEFAULT VALUES", "system_history"),
            (
                "INSERT INTO backup_job(id,operation,status) VALUES('01900000-0000-7000-8000-000000000001','check','succeeded')",
                "backups",
            ),
            (
                "UPDATE system_maintenance_state SET message='committed SSE state', revision=revision+1",
                "maintenance",
            ),
            (
                "INSERT INTO statistics_instance(instance_id,status) VALUES('sse-fixture','{}')",
                "statistics_cache",
            ),
            (
                "INSERT INTO product_rule_version(revision,document,sha256,author,reason) VALUES(999,'{}','fixture','fixture','fixture')",
                "product_rules",
            ),
            (
                "INSERT INTO syslog_target_status(target_id) VALUES('01900000-0000-7000-8000-000000000002')",
                "syslog_status",
            ),
            (
                "UPDATE intel_source SET name=name||' updated' WHERE id='01800000-0000-7000-8000-000000000001'",
                "intel_sources",
            ),
            (
                "INSERT INTO intel_sync_run(id,source_id,source_revision) VALUES('01900000-0000-7000-8000-000000000003','01800000-0000-7000-8000-000000000001',1)",
                "intel_jobs",
            ),
            (
                "INSERT INTO intel_article(id,source_id,source_revision,url,title,feed_hash) VALUES('01900000-0000-7000-8000-000000000004','01800000-0000-7000-8000-000000000001',1,'https://example.test/article','fixture','fixture')",
                "intel_articles",
            ),
        ] {
            let mut notifications = events.sender.subscribe();
            client.batch_execute(sql).await.unwrap();
            loop {
                let change = tokio::time::timeout(Duration::from_secs(2), notifications.recv())
                    .await
                    .unwrap()
                    .unwrap();
                if change.resource == resource {
                    break;
                }
            }
        }
        client.batch_execute("INSERT INTO api_credential(id,client_id,name,secret_hash,scopes,expires_at) SELECT '01900000-0000-7000-8000-000000000005',id,'fixture','fixture','{}',NOW()+INTERVAL '1 day' FROM api_client WHERE name='test app';
          INSERT INTO api_webhook(id,client_id,credential_id,url,event_types,signing_secret) SELECT '01900000-0000-7000-8000-000000000006',id,'01900000-0000-7000-8000-000000000005','https://example.test/hook','{}','fixture' FROM api_client WHERE name='test app';
          INSERT INTO api_event_outbox(event_id,client_id,event_type,resource_id,payload,dedup_key) SELECT '01900000-0000-7000-8000-000000000007',id,'fixture','fixture','{}','fixture' FROM api_client WHERE name='test app';").await.unwrap();
        for (sql, resource) in [
            (
                "INSERT INTO api_job(id,client_id,credential_id,policy_revision,kind,spec) SELECT '01900000-0000-7000-8000-000000000008',id,'01900000-0000-7000-8000-000000000005',1,'export','{}' FROM api_client WHERE name='test app'",
                "platform_jobs",
            ),
            (
                "INSERT INTO api_webhook_delivery(id,webhook_id,event_id) SELECT '01900000-0000-7000-8000-000000000009','01900000-0000-7000-8000-000000000006',id FROM api_event_outbox WHERE dedup_key='fixture'",
                "platform_deliveries",
            ),
        ] {
            let mut notifications = events.sender.subscribe();
            client.batch_execute(sql).await.unwrap();
            loop {
                let change = tokio::time::timeout(Duration::from_secs(2), notifications.recv())
                    .await
                    .unwrap()
                    .unwrap();
                if change.resource == resource {
                    assert_eq!(change.owner, Some(owner));
                    break;
                }
            }
        }
        // A multi-execution task can keep the same parent aggregate while the
        // maintenance execution counts change. Observe every count transition.
        let held_execution: i32 = client.query_one("UPDATE scan_task_execution SET execution_status='running',maintenance_hold=TRUE WHERE task_id=$1 RETURNING id", &[&task]).await.unwrap().get(0);
        client.execute("INSERT INTO scan_task_execution(task_id,execution_id,execution_status) VALUES($1,$2,'running')", &[&task,&Uuid::new_v4().to_string()]).await.unwrap();
        let parent: serde_json::Value = client
            .query_one("SELECT to_jsonb(t) FROM scan_task t WHERE id=$1", &[&task])
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            crate::system_maintenance::active_task_count(&pool)
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            crate::system_maintenance::held_task_count(&pool)
                .await
                .unwrap(),
            1
        );
        let mut notifications = events.sender.subscribe();
        let barrier = Uuid::new_v4().to_string();
        let payload = serde_json::json!({"resource":"test_barrier","key":barrier,"owner":null,"execution":null}).to_string();
        client
            .query_one("SELECT pg_notify('nm_resource_events',$1)", &[&payload])
            .await
            .unwrap();
        loop {
            let change = tokio::time::timeout(Duration::from_secs(2), notifications.recv())
                .await
                .unwrap()
                .unwrap();
            if change.resource == "test_barrier" && change.key == barrier {
                break;
            }
        }
        for (sql, running, held) in [
            (
                "UPDATE scan_task_execution SET maintenance_hold=FALSE WHERE task_id=$1 AND id=$2",
                2,
                0,
            ),
            (
                "UPDATE scan_task_execution SET execution_status='succeeded' WHERE task_id=$1 AND id=$2",
                1,
                0,
            ),
            (
                "DELETE FROM scan_task_execution WHERE task_id=$1 AND id<>$2",
                0,
                0,
            ),
        ] {
            client
                .execute(sql, &[&task, &held_execution])
                .await
                .unwrap();
            loop {
                let change = tokio::time::timeout(Duration::from_secs(2), notifications.recv())
                    .await
                    .unwrap()
                    .unwrap();
                if change.resource == "maintenance" {
                    break;
                }
            }
            assert_eq!(
                crate::system_maintenance::active_task_count(&pool)
                    .await
                    .unwrap(),
                running
            );
            assert_eq!(
                crate::system_maintenance::held_task_count(&pool)
                    .await
                    .unwrap(),
                held
            );
            let unchanged: serde_json::Value = client
                .query_one("SELECT to_jsonb(t) FROM scan_task t WHERE id=$1", &[&task])
                .await
                .unwrap()
                .get(0);
            assert_eq!(unchanged, parent);
        }
        // No local maintenance state is installed in this worker: the read must use committed SQL.
        let maintenance: serde_json::Value = test::call_and_read_body_json(
            &app,
            test::TestRequest::get()
                .uri("/api/admin/system-maintenance")
                .cookie(Cookie::new("session", foreign_token.clone()))
                .to_request(),
        )
        .await;
        assert_eq!(maintenance["data"]["message"], "committed SSE state");
        let scope = Scope {
            resource: "platform_jobs",
            key: None,
            execution: None,
        };
        assert!(
            !scope
                .permitted(&pool, &user(owner, 2), Some("foreign app"))
                .await
                .unwrap()
        );
        assert!(
            scope
                .permitted(&pool, &user(other, 1), Some("foreign app"))
                .await
                .unwrap()
        );
        let management = test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .app_data(web::Data::new(settings.clone()))
                .app_data(web::Data::new(crate::monitor::MonitorHandle::new(
                    settings.monitor.get().await,
                    pool.clone(),
                    String::new(),
                )))
                .app_data(web::Data::new(crate::statistics::StatisticsService::new()))
                .wrap(crate::middlewares::csrfmiddleware::CsrfMiddleware)
                .wrap(crate::middlewares::smiddleware::AuthMiddleware)
                .service(crate::handlers::utils::get_runtime_config_h)
                .service(crate::handlers::utils::save_runtime_config_h),
        )
        .await;
        let uri = "/api/config/runtime/sse";
        let ordinary_session = Uuid::new_v4().to_string();
        client.execute(
            "INSERT INTO session(user_id,token,csrf_token,totp_verify_successful) VALUES($1,$2,$2,TRUE)",
            &[&owner, &ordinary_session],
        ).await.unwrap();
        let denied = test::call_service(
            &management,
            test::TestRequest::get()
                .uri(uri)
                .cookie(Cookie::new("session", ordinary_session))
                .to_request(),
        )
        .await;
        assert_eq!(denied.status(), 403);
        let read = || {
            test::TestRequest::get()
                .uri(uri)
                .cookie(Cookie::new("session", foreign_token.clone()))
                .to_request()
        };
        let initial: serde_json::Value = test::call_and_read_body_json(&management, read()).await;
        assert_eq!(
            initial["data"]["document"],
            serde_json::json!({"per_session": 32, "per_instance": 512})
        );
        let update = |per_session, per_instance| {
            test::TestRequest::post()
                .uri(uri)
                .cookie(Cookie::new("session", foreign_token.clone()))
                .insert_header(("X-CSRF-Token", foreign_token.as_str()))
                .set_json(serde_json::json!({
                    "expectedRevision": initial["data"]["revision"],
                    "document": {"per_session": per_session, "per_instance": per_instance}
                }))
                .to_request()
        };
        assert_eq!(
            test::call_service(&management, update(3, 2)).await.status(),
            400
        );
        assert_eq!(
            test::call_service(&management, update(1, 2)).await.status(),
            200
        );
        assert_eq!(
            test::call_service(&management, update(2, 2)).await.status(),
            409
        );
        let connect = |token: &str| {
            test::TestRequest::get()
                .uri("/api/data/system-data/events")
                .cookie(Cookie::new("session", token.to_owned()))
                .to_request()
        };
        let open_stream = test::call_service(&app, connect(&foreign_token)).await;
        assert_eq!(open_stream.status(), 200);
        let saturated = test::call_service(&app, connect(&foreign_token)).await;
        assert_eq!(saturated.status(), 429);
        assert_eq!(saturated.headers().get("retry-after").unwrap(), "30");

        // A separate authenticated session for the same user has its own quota.
        let second_session = Uuid::new_v4().to_string();
        client.execute(
            "INSERT INTO session(user_id,token,csrf_token,totp_verify_successful) VALUES($1,$2,$2,TRUE)",
            &[&other, &second_session],
        ).await.unwrap();
        let second_stream = test::call_service(&app, connect(&second_session)).await;
        assert_eq!(second_stream.status(), 200);

        let third_session = Uuid::new_v4().to_string();
        client.execute(
            "INSERT INTO session(user_id,token,csrf_token,totp_verify_successful) VALUES($1,$2,$2,TRUE)",
            &[&other, &third_session],
        ).await.unwrap();
        assert_eq!(
            test::call_service(&app, connect(&third_session))
                .await
                .status(),
            429
        );
        drop(second_stream);
        assert_eq!(
            test::call_service(&app, connect(&third_session))
                .await
                .status(),
            200
        );

        use clap::Parser;
        let args =
            crate::config::Clis::try_parse_from(["networkm", "sse", "set", "--per-session", "2"])
                .unwrap();
        let Some(crate::config::ServerCommand::Sse { command }) = args.command else {
            panic!("expected SSE subcommand");
        };
        crate::sse_settings::execute(&pool, &command).await.unwrap();
        crate::sse_settings::refresh(&pool, &settings.sse)
            .await
            .unwrap();
        let changed: serde_json::Value = test::call_and_read_body_json(&management, read()).await;
        assert_eq!(
            changed["data"]["document"],
            serde_json::json!({"per_session": 2, "per_instance": 2})
        );
        assert_eq!(
            test::call_service(&app, connect(&foreign_token))
                .await
                .status(),
            200
        );
        drop(open_stream);
        drop(management);
        drop(app);
        listener.abort();
        let _ = listener.await;
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }
    #[test]
    fn only_registered_resources_inherit_read_permissions() {
        assert_eq!(query_path("/api/reports/events"), Some("/api/reports"));
        assert_eq!(
            query_path("/api/inbox/events"),
            Some("/api/inbox/unread-count")
        );
        for (template, _) in ROUTES {
            let path = template.replace("{id}", &Uuid::new_v4().to_string());
            assert!(query_path(&path).is_some(), "{path}");
        }
        assert_eq!(query_path("/api/admin/anything/events"), None);
        assert_eq!(query_path("/api/task/not-an-id/events"), None);
        assert_eq!(query_path("/api/config/events"), None);
        let id = Uuid::new_v4();
        for path in [
            "/api/target-monitor/rules".to_string(),
            "/api/target-monitor/changes".to_string(),
            format!("/api/target-monitor/rules/{id}/runs"),
            format!("/api/target-monitor/runs/{id}/changes"),
        ] {
            assert_eq!(query_path(&format!("{path}/events")), Some(path.as_str()));
        }
        assert_eq!(
            query_path("/api/target-monitor/rules/not-a-uuid/runs/events"),
            None
        );
    }
    #[actix_web::test]
    async fn admission_reaps_closed_http1_streams_without_evicting_live_clients() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let events = ResourceEvents::new(RuntimeConfig::new(
            SseLimits {
                per_session: 20,
                per_instance: 32,
            },
            1,
        ));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let data = web::Data::new(events.clone());
        let server = actix_web::HttpServer::new(move || {
            actix_web::App::new().app_data(data.clone()).route(
                "/",
                web::get().to(|events: web::Data<ResourceEvents>| async move {
                    let lease = events.lease("same").await.unwrap();
                    HttpResponse::Ok().streaming(futures_util::stream::unfold(
                        (lease, false),
                        |(mut lease, ready)| async move {
                            if ready {
                                lease.probes.changed().await.ok()?;
                            }
                            Some((
                                Ok::<_, actix_web::Error>(web::Bytes::from_static(b": probe\n\n")),
                                (lease, true),
                            ))
                        },
                    ))
                }),
            )
        })
        .workers(1)
        .listen(listener)
        .unwrap()
        .run();
        let handle = server.handle();
        actix_web::rt::spawn(server);
        let other = events.lease("other").await.unwrap();
        for _ in 0..20 {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            assert!(client.read(&mut [0; 1024]).await.unwrap() > 0);
        }
        let mut replacements = Vec::new();
        for _ in 0..20 {
            replacements.push(events.admit("same").await.unwrap());
        }
        assert!(events.admit("same").await.is_none());
        assert!(!other.probes.has_changed().unwrap());
        drop((replacements, other));
        assert_eq!(events.usage()["connections"], 0);
        handle.stop(false).await;
    }

    #[tokio::test]
    async fn unlimited_leases_count_connections_and_only_share_in_progress_checks() {
        let config = RuntimeConfig::new(
            SseLimits {
                per_session: 0,
                per_instance: 0,
            },
            1,
        );
        let events = ResourceEvents::new(config.clone());
        let mut leases = Vec::new();
        for _ in 0..5000 {
            leases.push(events.lease("same").await.unwrap());
        }
        let other = events.lease("other").await.unwrap();
        assert_eq!(
            events.usage(),
            serde_json::json!({"connections":5001,"sessions":2})
        );
        let pending = leases[0].heartbeat_check();
        assert!(Arc::ptr_eq(&pending, &leases[1].heartbeat_check()));
        assert!(!Arc::ptr_eq(&pending, &other.heartbeat_check()));
        assert!(pending.get_or_init(|| async { Err(()) }).await.is_err());
        assert!(!Arc::ptr_eq(&pending, &leases[1].heartbeat_check()));
        config
            .replace(
                SseLimits {
                    per_session: 1,
                    per_instance: 0,
                },
                2,
            )
            .await;
        assert!(events.lease("same").await.is_none());
        assert!(events.lease("third").await.is_some());
        config
            .replace(
                SseLimits {
                    per_session: 0,
                    per_instance: 2,
                },
                3,
            )
            .await;
        assert!(events.lease("third").await.is_none());
        drop(leases);
        assert!(events.lease("other").await.is_some());
        drop(other);
        assert_eq!(events.usage()["sessions"], 0);
    }

    #[tokio::test]
    async fn connection_leases_follow_live_session_and_instance_limits() {
        let config = RuntimeConfig::new(
            SseLimits {
                per_session: 2,
                per_instance: 3,
            },
            1,
        );
        let events = ResourceEvents::new(config.clone());
        let first = events.lease("first").await.unwrap();
        let second = events.lease("first").await.unwrap();
        assert!(events.lease("first").await.is_none());
        let other_session = events.lease("second").await.unwrap();
        assert!(events.lease("third").await.is_none());

        config
            .replace(
                SseLimits {
                    per_session: 1,
                    per_instance: 2,
                },
                2,
            )
            .await;
        assert_eq!(events.connections.lock().unwrap().total, 3);
        drop(first);
        assert!(events.lease("third").await.is_none());
        drop(other_session);
        assert!(events.lease("first").await.is_none());
        let third_session = events.lease("third").await.unwrap();

        config
            .replace(
                SseLimits {
                    per_session: 4,
                    per_instance: 10,
                },
                3,
            )
            .await;
        let extra = events.lease("first").await.unwrap();
        drop((second, third_session, extra));
        let connections = events.connections.lock().unwrap();
        assert_eq!(connections.total, 0);
        assert!(connections.by_session.is_empty());
    }
}
