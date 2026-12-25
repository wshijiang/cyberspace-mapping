-- Resource invalidations contain identifiers only. PostgreSQL delivers NOTIFY
-- after commit and coalesces identical payloads within a transaction.
CREATE OR REPLACE FUNCTION notify_resource_change() RETURNS trigger AS $$
DECLARE
    row_data JSONB;
    resource_key TEXT;
    resource_owner INTEGER;
    execution_key TEXT;
    ignored_fields TEXT[] := ARRAY['lease_expires_at','lease_until','claim_token','locked_at','updated_at'];
BEGIN
    IF TG_ARGV[0] = 'system_history' THEN
        IF TG_OP = 'UPDATE' THEN
            IF (OLD.id, OLD.create_time, OLD.cpu, OLD.ram, OLD.disk, OLD.db_postgresql, OLD.db_elasticsearch)
               IS NOT DISTINCT FROM
               (NEW.id, NEW.create_time, NEW.cpu, NEW.ram, NEW.disk, NEW.db_postgresql, NEW.db_elasticsearch)
            THEN
                RETURN NULL;
            END IF;
        END IF;
        PERFORM pg_notify('nm_resource_events', json_build_object(
            'resource', TG_ARGV[0],
            'key', CASE TG_OP WHEN 'DELETE' THEN OLD.id::TEXT WHEN 'TRUNCATE' THEN '' ELSE NEW.id::TEXT END,
            'sample_times', CASE WHEN TG_OP = 'TRUNCATE' THEN NULL ELSE
                array_remove(ARRAY[
                    CASE WHEN TG_OP IN ('UPDATE', 'DELETE') THEN OLD.create_time END,
                    CASE WHEN TG_OP IN ('INSERT', 'UPDATE') THEN NEW.create_time END
                ], NULL)
            END)::TEXT);
        RETURN NULL;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF TG_TABLE_NAME IN ('scanner_info', 'scanner_outage')
           AND current_setting('nm.scanner_heartbeat', TRUE) = 'on' THEN
            -- The committed heartbeat timestamp refreshes these views through the presence sampler.
            -- Keep heartbeat state and recovery commits independent of the shared NOTIFY lock.
            RETURN NULL;
        END IF;
        IF TG_TABLE_NAME = 'scan_task_execution'
           AND current_setting('nm.scanner_heartbeat', TRUE) = 'on' THEN
            IF NEW.execution_status IS NOT DISTINCT FROM OLD.execution_status
               AND NEW.cancel_requested IS NOT DISTINCT FROM OLD.cancel_requested
               AND NEW.maintenance_hold IS NOT DISTINCT FROM OLD.maintenance_hold THEN
                -- Lease-only heartbeat renewal does not change visible execution state; avoid to_jsonb diff overhead.
                RETURN NULL;
            END IF;
        END IF;
        IF TG_TABLE_NAME = 'scanner_info' THEN
            IF OLD.last_seen_at IS DISTINCT FROM NEW.last_seen_at THEN
                -- The presence sampler invalidates open views after telemetry-only heartbeats.
                -- Keep these high-frequency writes out of the shared NOTIFY queue at commit.
                ignored_fields := ignored_fields || ARRAY[
                    'last_seen_at','update_time','outage_monitored_at','uptime',
                    'network_capabilities_updated_at','scan_capabilities_updated_at','config_reported_at',
                    'latency_rtt_us','latency_network_rtt_us','latency_server_processing_us',
                    'latency_probe_id','latency_measured_at'
                ];
            END IF;
        END IF;
        IF (to_jsonb(NEW) - ignored_fields) = (to_jsonb(OLD) - ignored_fields) THEN
            RETURN NULL;
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN row_data := to_jsonb(OLD);
    ELSE row_data := to_jsonb(NEW); END IF;

    IF TG_ARGV[0]='preferences' AND row_data->>'namespace'<>'general' THEN RETURN NULL; END IF;
    IF TG_ARGV[1] = 'execution' THEN
        SELECT t.task_id, t.user_id, e.execution_id
          INTO resource_key, resource_owner, execution_key
          FROM scan_task_execution e JOIN scan_task t ON t.id=e.task_id
         WHERE e.id=(row_data->>'execution_id')::INTEGER;
    ELSIF TG_ARGV[1] = 'task_execution' THEN
        SELECT task_id, user_id INTO resource_key, resource_owner
          FROM scan_task WHERE id=(row_data->>'task_id')::INTEGER;
        execution_key := row_data->>'execution_id';
    ELSIF TG_ARGV[1] = 'platform_webhook' THEN
        SELECT a.client_id::TEXT, a.owner_user_id INTO resource_key, resource_owner
          FROM api_webhook w JOIN api_client a ON a.id=w.client_id WHERE w.id=(row_data->>'webhook_id')::UUID;
    ELSIF TG_ARGV[1] = 'platform_client' THEN
        SELECT client_id::TEXT, owner_user_id INTO resource_key, resource_owner
          FROM api_client WHERE id=(row_data->>'client_id')::INTEGER;
    ELSIF TG_ARGV[1] = 'binding_connection' THEN
        FOR resource_key IN SELECT id::TEXT FROM notification_channel WHERE settings->>'feishu_app_id'=row_data->>'app_id' LOOP
            PERFORM pg_notify('nm_resource_events', json_build_object('resource', TG_ARGV[0], 'key', resource_key, 'owner', NULL, 'execution', NULL)::TEXT);
        END LOOP;
        RETURN NULL;
    ELSIF TG_ARGV[1] = 'monitor_rule' THEN
        SELECT id::TEXT, created_by INTO resource_key, resource_owner
          FROM target_monitor_rule WHERE id=(row_data->>'rule_id')::UUID;
        IF resource_key IS NOT NULL THEN
            PERFORM pg_notify('nm_resource_events', json_build_object(
                'resource', 'monitor_runs',
                'key', COALESCE(row_data->>'run_id', row_data->>'id'),
                'owner', resource_owner, 'execution', NULL)::TEXT);
        END IF;
    ELSE
        resource_key := row_data->>TG_ARGV[1];
        IF TG_NARGS > 2 THEN resource_owner := (row_data->>TG_ARGV[2])::INTEGER; END IF;
    END IF;
    IF resource_key IS NOT NULL THEN
        PERFORM pg_notify('nm_resource_events', json_build_object(
            'resource', TG_ARGV[0], 'key', resource_key,
            'owner', resource_owner, 'execution', execution_key)::TEXT);
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DO $$
DECLARE entry TEXT[]; trigger_name TEXT;
BEGIN
    FOREACH entry SLICE 1 IN ARRAY ARRAY[
        ['data_import_task','imports','id','created_by'],
        ['data_export_task','exports','id','created_by'],
        ['federation_run','federation','id','requested_by'],
        ['domain_discovery_job','discovery','id','owner_id'],
        ['report_run','reports','id',''],
        ['report_delivery','reports','report_id',''],
        ['scan_task','tasks','task_id','user_id'],
        ['scan_task_execution','tasks','task_execution',''],
        ['scan_upload_stream','tasks','execution',''],
        ['scan_projection_outbox','tasks','execution',''],
        ['os_detection_outbox','tasks','execution',''],
        ['web_detection_outbox','tasks','execution',''],
        ['notification_inbox','inbox','id','user_id'],
        ['target_monitor_rule','monitor_rules','id','created_by'],
        ['target_monitor_run','monitor_rules','monitor_rule',''],
        ['target_monitor_change','monitor_rules','monitor_rule',''],
        ['system_status','system_history','id',''],
        ['scan_task','dashboard','task_id','user_id'],
        ['scanner_info','scanners','scanner_id',''],
        ['scanner_info','scanner_detail','scanner_id',''],
        ['scanner_info','dashboard','scanner_id',''],
        ['scanner_outage','scanners','scanner_id',''],
        ['scanner_outage','scanner_detail','scanner_id',''],
        ['scanner_outage','dashboard','scanner_id',''],
        ['scanner_latency_sample','scanner_latency','scanner_id',''],
        ['scanner_diagnostic_job','scanner_diagnostics','scanner_id',''],
        ['scanner_log_file','scanner_diagnostics','scanner_id',''],
        ['scanner_error_event','scanner_diagnostics','scanner_id',''],
        ['scanner_incident','scanner_diagnostics','scanner_id',''],
        ['backup_job','backups','id',''],
        ['elasticsearch_restore_mode_state','es_restore_mode','singleton',''],
        ['elasticsearch_backup_job','es_backups','id',''],
        ['system_maintenance_state','maintenance','singleton',''],
        ['scan_task','maintenance','task_id',''],
        ['scan_task_execution','maintenance','id',''],
        ['users','access','id','id'],
        ['runtime_configuration','preferences','namespace',''],
        ['statistics_instance','statistics_cache','instance_id',''],
        ['product_rule_library','product_rules','singleton',''],
        ['product_rule_version','product_rules','revision',''],
        ['product_rule_backfill','product_rules','revision',''],
        ['syslog_target_status','syslog_status','target_id',''],
        ['syslog_metric_minute','syslog_status','target_id',''],
        ['syslog_backfill_job','syslog_jobs','id',''],
        ['intel_source','intel_sources','id',''],
        ['intel_sync_run','intel_jobs','id',''],
        ['intel_sync_run','intel_sources','source_id',''],
        ['intel_article','intel_articles','id',''],
        ['notification_delivery','notification_deliveries','id',''],
        ['feishu_binding_request','feishu_binding','channel_id',''],
        ['feishu_binding_connection','feishu_binding','binding_connection',''],
        ['api_job','platform_jobs','platform_client',''],
        ['api_webhook_delivery','platform_deliveries','platform_webhook',''],
        ['api_job','platform_overview','platform_client',''],
        ['api_webhook_delivery','platform_overview','platform_webhook',''],
        ['api_call_log','platform_overview','platform_client',''],
        ['api_client','platform_overview','client_id','owner_user_id'],
        ['api_console_grant','access','user_id','user_id']
    ] LOOP
        IF to_regclass(entry[1]) IS NULL THEN CONTINUE; END IF;
        -- Separate names allow one table to invalidate several actual query resources.
        trigger_name := 'resource_changed_' || entry[2];
        EXECUTE format('DROP TRIGGER IF EXISTS resource_changed ON %I', entry[1]);
        EXECUTE format('DROP TRIGGER IF EXISTS %I ON %I', trigger_name, entry[1]);
        EXECUTE format('CREATE TRIGGER %I AFTER INSERT OR UPDATE OR DELETE ON %I
            FOR EACH ROW EXECUTE FUNCTION notify_resource_change(%L,%L,%L)',
            trigger_name,entry[1],entry[2],entry[3],entry[4]);
    END LOOP;
    IF to_regclass('system_status') IS NOT NULL THEN
        DROP TRIGGER IF EXISTS resource_changed_system_history_truncate ON system_status;
        CREATE TRIGGER resource_changed_system_history_truncate AFTER TRUNCATE ON system_status
            FOR EACH STATEMENT EXECUTE FUNCTION notify_resource_change('system_history','id','');
    END IF;
END;
$$;
