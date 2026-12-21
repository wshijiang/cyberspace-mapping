use super::{Period, PeriodType, cleanup, config, isolated_pool, report, storage, worker};
use chrono::NaiveDate;
use deadpool_postgres::Pool;
use serde_json::json;
use std::time::Instant;

async fn seed(pool: &Pool) {
    let client = pool.get().await.unwrap();
    client.batch_execute(
        "CREATE EXTENSION IF NOT EXISTS pg_stat_statements WITH SCHEMA public;
         CREATE TEMP TABLE report_benchmark_seed AS
         SELECT row_number() OVER (ORDER BY start_at, n)::INT AS id,
                (EXTRACT(EPOCH FROM start_at + (end_at - start_at) * n / (executions + 1)) * 1000)::BIGINT AS end_ms,
                facts
         FROM (VALUES
             ('2026-08-01 00:00+08'::TIMESTAMPTZ,'2026-10-01 00:00+08'::TIMESTAMPTZ,49841,5),
             ('2026-10-01 00:00+08','2026-11-01 00:00+08',13448,70),
             ('2026-11-01 00:00+08','2026-12-01 00:00+08',12900,60),
             ('2026-12-07 00:00+08','2026-12-14 00:00+08',5047,75),
             ('2026-12-14 00:00+08','2026-12-19 00:00+08',2881,70),
             ('2026-12-19 00:00+08','2026-12-20 00:00+08',291,34),
             ('2026-12-20 00:00+08','2026-12-21 00:00+08',592,7)
         ) AS period(start_at,end_at,executions,facts)
         CROSS JOIN LATERAL generate_series(1, executions) AS n;
         INSERT INTO scan_task(id,user_id,task_id,task_initiator,task_target,task_create_time,task_start_time,task_end_time,task_status)
         SELECT id,1,'report-benchmark-task-'||id,'benchmark','{}',end_ms-300000,end_ms-240000,end_ms,'succeeded'
         FROM report_benchmark_seed ORDER BY id;
         INSERT INTO scan_task_execution(id,execution_id,task_id,assigned_scanner_id,execution_status,task_start_time,task_end_time,result_observation_count)
         SELECT id,'report-benchmark-execution-'||id,id,'scanner-'||id%3,'succeeded',end_ms-240000,end_ms,facts*6
         FROM report_benchmark_seed ORDER BY id;
         INSERT INTO analytics_outbox(execution_id,status)
         SELECT id,'completed' FROM report_benchmark_seed ORDER BY id;
         INSERT INTO analytics_distribution_30m(execution_id,bucket_start,owner_id,scanner_id,task_source,dimension,label,endpoint_count)
         SELECT id,to_timestamp((end_ms-3600000)/1000),1,'scanner-'||id%3,'manual',
                CASE WHEN pos%3=0 THEN 'service' ELSE 'port' END,
                'label-'||((id*73+pos*121)%11851),1+(pos%11)
         FROM report_benchmark_seed CROSS JOIN LATERAL generate_series(1,facts) AS pos ORDER BY id,pos;
         INSERT INTO analytics_discovery_fact(execution_id,day_start,owner_id,scanner_id,task_source,ip_address)
         SELECT id,to_timestamp((end_ms-3600000)/1000)::DATE,1,'scanner-'||id%3,'manual',
                INET '198.18.0.0'+((id*59+pos*5)%32000)::BIGINT
         FROM report_benchmark_seed CROSS JOIN LATERAL generate_series(1,GREATEST(1,facts*47/100)) AS pos ORDER BY id,pos;
         DROP TABLE report_benchmark_seed;
         INSERT INTO report_run(id,period_type,period_start,period_end,source,status,task_snapshot)
         SELECT md5('historical-report-'||i)::UUID,'daily','2026-07-01'::TIMESTAMPTZ+i*INTERVAL '1 day',
                '2026-07-01'::TIMESTAMPTZ+(i+1)*INTERVAL '1 day','manual','ready','{}'
         FROM generate_series(1,18) AS i;
         INSERT INTO report_input_execution(report_id,execution_id,period_slot,expected_observations)
         SELECT md5('historical-report-'||i)::UUID,((i-1)*4000)+n,
                CASE WHEN n<5000 THEN 'previous' ELSE 'current' END,30
         FROM generate_series(1,18) AS i CROSS JOIN generate_series(1,10000) AS n;
         ALTER TABLE report_input_execution SET (autovacuum_enabled=false);
         ANALYZE report_input_execution, scan_task, scan_task_execution, analytics_outbox,
                 analytics_distribution_30m, analytics_discovery_fact;"
    ).await.unwrap();
}

#[tokio::test]
#[ignore = "requires disposable REPORT_TEST_DATABASE_URL with pg_stat_statements preloaded"]
async fn benchmark_report_generation() {
    let (pool, schema) = isolated_pool().await;
    seed(&pool).await;
    let renderer = super::super::service::ReportRenderService::builtin().await;
    let analytics = config();
    let periods = [
        (PeriodType::Daily, (2026, 12, 20), [592, 291]),
        (PeriodType::Weekly, (2026, 12, 20), [3764, 5047]),
        (PeriodType::Monthly, (2026, 11, 30), [12900, 13448]),
    ];
    for trial in 0..6 {
        for (kind, (year, month, day), [current, previous]) in periods
            .iter()
            .copied()
            .cycle()
            .skip(trial % periods.len())
            .take(periods.len())
        {
            let date = NaiveDate::from_ymd_opt(year, month, day).unwrap();
            let period = Period::containing_in(kind, date, "Asia/Shanghai", 0).unwrap();
            let client = pool.get().await.unwrap();
            client
                .batch_execute("SELECT public.pg_stat_statements_reset();")
                .await
                .unwrap();
            drop(client);

            let started = Instant::now();
            let id = storage::create(&pool, &period, Some(1), "manual", None)
                .await
                .unwrap();
            let queued = Instant::now();
            assert!(
                worker::process_one_with_renderer(&pool, &analytics, &renderer)
                    .await
                    .unwrap()
            );
            let ready = Instant::now();
            let archived = report(&pool, id).await;
            assert_eq!(
                archived.get::<_, String>("status"),
                "ready",
                "{:?}",
                archived.get::<_, Option<String>>("last_error")
            );
            let quality: serde_json::Value = archived.get("quality");
            assert_eq!(quality["current"]["ready"], current);
            assert_eq!(quality["previous"]["ready"], previous);
            let client = pool.get().await.unwrap();
            let sql = client.query_one(
                "SELECT jsonb_build_object('calls',SUM(calls),'elapsed_ms',SUM(total_exec_time),
                        'hit_blocks',SUM(shared_blks_hit),'read_blocks',SUM(shared_blks_read),
                        'temp_written_blocks',SUM(temp_blks_written))
                 FROM public.pg_stat_statements WHERE dbid = (SELECT oid FROM pg_database WHERE datname=current_database())
                   AND (query LIKE 'SELECT COUNT(DISTINCT %analytics_discovery_fact%'
                        OR query LIKE 'SELECT dimension, label, SUM(endpoint_count)%'
                        OR query LIKE 'SELECT ARRAY(SELECT execution_id FROM report_input_execution%');", &[],
            ).await.unwrap();
            let stats: serde_json::Value = sql.get(0);
            assert!(
                stats["calls"].as_i64().unwrap() >= 4,
                "missing query counters"
            );
            eprintln!(
                "REPORT_BENCH {}",
                json!({
                    "period": kind.as_str(), "trial": trial, "current": current,"previous": previous,
                    "queue_ms": (queued-started).as_secs_f64()*1000.0,
                    "worker_ms": (ready-queued).as_secs_f64()*1000.0,
                    "total_ms": (ready-started).as_secs_f64()*1000.0,
                    "checksum": archived.get::<_, String>("content_checksum"), "scan_queries": stats,
                })
            );
            client
                .execute("DELETE FROM report_run WHERE id=$1;", &[&id])
                .await
                .unwrap();
        }
    }
    cleanup(&pool, schema).await;
}
