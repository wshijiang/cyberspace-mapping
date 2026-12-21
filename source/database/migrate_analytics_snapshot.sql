ALTER TABLE analytics_outbox ADD COLUMN IF NOT EXISTS heartbeat_at TIMESTAMPTZ;
ALTER TABLE analytics_outbox ADD COLUMN IF NOT EXISTS manual_recalc_only BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE analytics_outbox ADD COLUMN IF NOT EXISTS manual_recalc_cancelled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE analytics_snapshot_build ADD COLUMN IF NOT EXISTS advance_watermark BOOLEAN NOT NULL DEFAULT TRUE;

ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS es_pending BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS es_after TEXT;
ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS es_retry_at TIMESTAMPTZ;
ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS es_error TEXT;
ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS es_window_start TIMESTAMPTZ;
ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS es_window_limit TIMESTAMPTZ;
ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS es_window_origin TIMESTAMPTZ;
ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS es_processed_executions BIGINT NOT NULL DEFAULT 0;
ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS es_attempts INT NOT NULL DEFAULT 0;
ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS local_total BIGINT NOT NULL DEFAULT 0;
ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS failed_at TIMESTAMPTZ;
ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS cancelled_at TIMESTAMPTZ;

-- An ES-only execution has no local owner or task. Keep its identity separate
-- from scan_task_execution so task history and report inputs stay authoritative.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_constraint
        WHERE conrelid = 'users'::regclass AND conname = 'users_analytics_owner_reserved') THEN
        ALTER TABLE users ADD CONSTRAINT users_analytics_owner_reserved CHECK (id <> '-2147483648'::INTEGER);
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS analytics_es_execution (
    id INTEGER GENERATED ALWAYS AS IDENTITY (INCREMENT BY -1 MINVALUE -2147483647 START WITH -1) PRIMARY KEY,
    public_id TEXT NOT NULL UNIQUE,
    first_at TIMESTAMPTZ NOT NULL,
    last_at TIMESTAMPTZ NOT NULL,
    rebuilt_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS analytics_es_discovery_fact (
    PRIMARY KEY (execution_id, day_start, scanner_id, task_source, ip_address),
    FOREIGN KEY (execution_id) REFERENCES analytics_es_execution(id) ON DELETE CASCADE,
    CHECK (execution_id < 0 AND owner_id = '-2147483648'::INTEGER)
) INHERITS (analytics_discovery_fact);
CREATE INDEX IF NOT EXISTS idx_analytics_es_discovery_time
    ON analytics_es_discovery_fact(first_observed_at, owner_id, scanner_id, task_source);
CREATE TABLE IF NOT EXISTS analytics_es_distribution_30m (
    PRIMARY KEY (execution_id, bucket_start, scanner_id, task_source, dimension, label),
    FOREIGN KEY (execution_id) REFERENCES analytics_es_execution(id) ON DELETE CASCADE,
    CHECK (execution_id < 0 AND owner_id = '-2147483648'::INTEGER)
) INHERITS (analytics_distribution_30m);
CREATE INDEX IF NOT EXISTS idx_analytics_es_distribution_time
    ON analytics_es_distribution_30m(bucket_start, owner_id, scanner_id, task_source, dimension);

-- A normally published snapshot takes over if its task is subsequently restored into PG.
CREATE OR REPLACE FUNCTION analytics_release_es_only_facts() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM analytics_es_execution
    WHERE public_id = (SELECT execution_id FROM scan_task_execution WHERE id = NEW.execution_id);
    RETURN NULL;
END $$;
CREATE OR REPLACE TRIGGER analytics_es_facts_takeover AFTER INSERT OR UPDATE OF status ON analytics_outbox
FOR EACH ROW WHEN (NEW.status = 'completed')
EXECUTE FUNCTION analytics_release_es_only_facts();
