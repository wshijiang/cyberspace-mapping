-- Lightweight instance metadata; aggregation queries reuse existing indexes.
CREATE TABLE IF NOT EXISTS statistics_instance (
    instance_id TEXT PRIMARY KEY,
    status JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS analytics_recalculation (
    requested_at TIMESTAMPTZ PRIMARY KEY,
    affected_period TSTZRANGE NOT NULL,
    snapshot_build_started_at TIMESTAMPTZ,
    snapshot_completed_at TIMESTAMPTZ
);
ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS snapshot_affected_period TSTZRANGE;
ALTER TABLE analytics_recalculation ADD COLUMN IF NOT EXISTS snapshot_updated_at TIMESTAMPTZ;
