CREATE TABLE IF NOT EXISTS cdn_provider (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('cdn', 'waf', 'edge_proxy', 'cloud_hosting')),
  builtin BOOLEAN NOT NULL DEFAULT FALSE,
  self_operated BOOLEAN NOT NULL DEFAULT FALSE,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cdn_dataset (
  id BIGSERIAL PRIMARY KEY,
  source TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('staged', 'active', 'superseded', 'rejected')),
  sha256 TEXT NOT NULL,
  entry_count INTEGER NOT NULL,
  content BYTEA NOT NULL,
  diff_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
  fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  activated_at TIMESTAMPTZ,
  activated_by INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS cdn_dataset_one_active
  ON cdn_dataset(source) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS cdn_custom_rule (
  id BIGSERIAL PRIMARY KEY,
  provider_id TEXT NOT NULL REFERENCES cdn_provider(id),
  signal TEXT NOT NULL CHECK (signal IN ('ip_range', 'asn', 'cname_suffix', 'header', 'tls_name', 'tls_issuer', 'port_profile')),
  strength TEXT NOT NULL CHECK (strength IN ('strong', 'medium', 'weak')),
  dedicated BOOLEAN NOT NULL DEFAULT FALSE,
  value TEXT NOT NULL,
  override_rule_id TEXT,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  note TEXT,
  created_by INTEGER,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (provider_id, signal, value)
);

CREATE TABLE IF NOT EXISTS cdn_revision_job (
  id BIGSERIAL PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('range', 'rule')),
  revision BIGINT NOT NULL,
  changed_cidrs JSONB NOT NULL DEFAULT '[]'::jsonb,
  changed_suffixes JSONB NOT NULL DEFAULT '[]'::jsonb,
  target TEXT NOT NULL CHECK (target IN ('current_endpoint', 'domain_asset')),
  cursor JSONB,
  done BOOLEAN NOT NULL DEFAULT FALSE,
  claim_token UUID,
  lease_expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS cdn_revision_job_pending
  ON cdn_revision_job(done, id) WHERE done = FALSE;

ALTER TABLE cdn_revision_job
  ADD COLUMN IF NOT EXISTS selectors JSONB,
  ADD COLUMN IF NOT EXISTS last_claimed_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS batch_id UUID,
  ADD COLUMN IF NOT EXISTS start_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS end_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS visited_count BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS written_count BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS estimated_total BIGINT,
  ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS last_error TEXT,
  ADD COLUMN IF NOT EXISTS failed_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS cancelled_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

CREATE INDEX IF NOT EXISTS cdn_revision_job_pending_order
  ON cdn_revision_job((COALESCE(last_claimed_at, created_at)), id) WHERE done = FALSE;

CREATE INDEX IF NOT EXISTS cdn_revision_job_batch_id
  ON cdn_revision_job(batch_id) WHERE batch_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS cdn_matcher_revision (
  singleton BOOLEAN PRIMARY KEY CHECK (singleton),
  revision BIGINT NOT NULL
);

ALTER TABLE cdn_matcher_revision
  ADD COLUMN IF NOT EXISTS official_feed_precedence_applied BOOLEAN NOT NULL DEFAULT FALSE;

INSERT INTO cdn_matcher_revision (singleton, revision)
SELECT TRUE, 1 + GREATEST(
  COALESCE((SELECT MAX(id) FROM cdn_dataset), 0),
  COALESCE((SELECT MAX(id) FROM cdn_custom_rule), 0)
)
ON CONFLICT (singleton) DO NOTHING;
