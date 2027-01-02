-- Distributed large-address sharding, scanner throughput tiers, and rebalance state.
-- Idempotent migration executed on server startup.

ALTER TABLE scan_task ADD COLUMN IF NOT EXISTS sharding_mode TEXT NOT NULL DEFAULT 'none';
ALTER TABLE scan_task ADD COLUMN IF NOT EXISTS shard_total INT NOT NULL DEFAULT 1;
ALTER TABLE scan_task ADD COLUMN IF NOT EXISTS estimated_packets BIGINT NOT NULL DEFAULT 0;
ALTER TABLE scan_task ADD COLUMN IF NOT EXISTS shard_plan JSONB;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'scan_task_sharding_mode_check'
    ) THEN
        ALTER TABLE scan_task ADD CONSTRAINT scan_task_sharding_mode_check
            CHECK (sharding_mode IN ('none', 'eager', 'lazy'));
    END IF;
END $$;

ALTER TABLE scan_task_execution ADD COLUMN IF NOT EXISTS execution_kind TEXT NOT NULL DEFAULT 'full';
ALTER TABLE scan_task_execution ADD COLUMN IF NOT EXISTS shard_index INT;
ALTER TABLE scan_task_execution ADD COLUMN IF NOT EXISTS shard_targets INET[];
ALTER TABLE scan_task_execution ADD COLUMN IF NOT EXISTS shard_ports TEXT;
ALTER TABLE scan_task_execution ADD COLUMN IF NOT EXISTS estimated_packets BIGINT NOT NULL DEFAULT 0;
ALTER TABLE scan_task_execution ADD COLUMN IF NOT EXISTS masscan_seed BIGINT;
ALTER TABLE scan_task_execution ADD COLUMN IF NOT EXISTS progress_pct REAL NOT NULL DEFAULT 0;
ALTER TABLE scan_task_execution ADD COLUMN IF NOT EXISTS reported_resume_index BIGINT NOT NULL DEFAULT 0;
ALTER TABLE scan_task_execution ADD COLUMN IF NOT EXISTS measured_pps DOUBLE PRECISION;
ALTER TABLE scan_task_execution ADD COLUMN IF NOT EXISTS rebalance_count INT NOT NULL DEFAULT 0;
ALTER TABLE scan_task_execution ADD COLUMN IF NOT EXISTS cancel_reason TEXT;
ALTER TABLE scan_task_execution ADD COLUMN IF NOT EXISTS low_pps_strikes INT NOT NULL DEFAULT 0;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'scan_task_execution_kind_check'
    ) THEN
        ALTER TABLE scan_task_execution ADD CONSTRAINT scan_task_execution_kind_check
            CHECK (execution_kind IN ('full', 'shard'));
    END IF;
END $$;

-- Replace the table-level unique constraint with partial unique indexes so a task
-- may own multiple shard executions while preserving exact uniqueness for full executions.
ALTER TABLE scan_task_execution DROP CONSTRAINT IF EXISTS uk_task_execution_scanner;

CREATE UNIQUE INDEX IF NOT EXISTS uk_task_execution_full_scanner
    ON scan_task_execution (task_id, requested_scanner_id)
    WHERE execution_kind = 'full' AND requested_scanner_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uk_task_execution_shard_index
    ON scan_task_execution (task_id, shard_index)
    WHERE execution_kind = 'shard' AND execution_status <> 'superseded';

CREATE INDEX IF NOT EXISTS idx_scan_task_lazy_sharding
    ON scan_task (id)
    WHERE sharding_mode = 'lazy' AND task_status IN ('pending', 'running');

CREATE INDEX IF NOT EXISTS idx_scan_task_execution_shard_pending
    ON scan_task_execution (task_id, shard_index)
    WHERE execution_kind = 'shard' AND execution_status = 'pending';

-- Scanner throughput & capacity tier telemetry.
ALTER TABLE scanner_info ADD COLUMN IF NOT EXISTS measured_pps_ewma DOUBLE PRECISION;
ALTER TABLE scanner_info ADD COLUMN IF NOT EXISTS configured_rate INT;
ALTER TABLE scanner_info ADD COLUMN IF NOT EXISTS capacity_tier TEXT NOT NULL DEFAULT 'standard';
ALTER TABLE scanner_info ADD COLUMN IF NOT EXISTS throttle_until TIMESTAMPTZ;
ALTER TABLE scanner_info ADD COLUMN IF NOT EXISTS cpu_usage_pct REAL;
ALTER TABLE scanner_info ADD COLUMN IF NOT EXISTS mem_usage_pct REAL;
ALTER TABLE scanner_info ADD COLUMN IF NOT EXISTS active_pps DOUBLE PRECISION;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'scanner_info_capacity_tier_check'
    ) THEN
        ALTER TABLE scanner_info ADD CONSTRAINT scanner_info_capacity_tier_check
            CHECK (capacity_tier IN ('high', 'standard', 'low', 'throttled'));
    END IF;
END $$;
