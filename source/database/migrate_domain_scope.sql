-- Domain discovery v2: scopes are the control plane. Domain assets themselves
-- live in Elasticsearch (authoritative); PostgreSQL keeps configuration, run
-- jobs and the task bookkeeping needed to reconcile scanner results.
CREATE TABLE IF NOT EXISTS domain_scope (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    config JSONB NOT NULL,
    legacy_key TEXT UNIQUE,
    revision BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ
);
-- seeded_revision: last revision whose seeds/exclusions were applied to ES assets.
-- purged_at: ES assets of a soft-deleted scope were removed.
ALTER TABLE domain_scope ADD COLUMN IF NOT EXISTS seeded_revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE domain_scope ADD COLUMN IF NOT EXISTS purged_at TIMESTAMPTZ;
-- change_notified_at: end of the last window summarized into a `domain.change` notification.
ALTER TABLE domain_scope ADD COLUMN IF NOT EXISTS change_notified_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
CREATE INDEX IF NOT EXISTS domain_scope_owner_idx
    ON domain_scope (owner_id, created_at DESC) WHERE deleted_at IS NULL;

-- Historical rule documents identify retired jobs and remain readable for audit.
ALTER TABLE domain_discovery_job ADD COLUMN IF NOT EXISTS automatic_rule JSONB;
ALTER TABLE domain_discovery_job ADD COLUMN IF NOT EXISTS scope_id UUID REFERENCES domain_scope(id) ON DELETE CASCADE;
ALTER TABLE domain_discovery_job ADD COLUMN IF NOT EXISTS scope_revision BIGINT;
ALTER TABLE domain_discovery_job ADD COLUMN IF NOT EXISTS module TEXT;
ALTER TABLE domain_discovery_job ADD COLUMN IF NOT EXISTS run_trigger TEXT;
CREATE INDEX IF NOT EXISTS domain_discovery_scope_idx
    ON domain_discovery_job (scope_id, module, seed, created_at DESC) WHERE scope_id IS NOT NULL;

-- Scanner tasks generated for a scope; reconciled into ES assets after completion.
CREATE TABLE IF NOT EXISTS domain_scope_task (
    task_id INTEGER PRIMARY KEY REFERENCES scan_task(id) ON DELETE CASCADE,
    scope_id UUID NOT NULL REFERENCES domain_scope(id) ON DELETE CASCADE,
    stage TEXT NOT NULL CHECK (stage IN ('dns', 'port', 'enum')),
    domains TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reconciled_at TIMESTAMPTZ
);
-- Active enumeration tasks (P2): the producing module and the depth of what they find.
ALTER TABLE domain_scope_task ADD COLUMN IF NOT EXISTS module TEXT;
ALTER TABLE domain_scope_task ADD COLUMN IF NOT EXISTS depth SMALLINT NOT NULL DEFAULT 0;
ALTER TABLE domain_scope_task DROP CONSTRAINT IF EXISTS domain_scope_task_stage_check;
ALTER TABLE domain_scope_task ADD CONSTRAINT domain_scope_task_stage_check
    CHECK (stage IN ('dns', 'port', 'enum'));
CREATE INDEX IF NOT EXISTS domain_scope_task_pending_idx
    ON domain_scope_task (created_at) WHERE reconciled_at IS NULL;
CREATE INDEX IF NOT EXISTS domain_scope_task_scope_idx ON domain_scope_task (scope_id, stage);
CREATE INDEX IF NOT EXISTS domain_scope_task_latest_port_idx
    ON domain_scope_task (created_at DESC, task_id DESC) WHERE stage = 'port';
CREATE INDEX IF NOT EXISTS domain_scope_active_task_idx
    ON scan_task (task_kind, task_status, id)
    WHERE generation_strategy = 'domain_scope' AND task_status IN ('pending', 'running');

-- One-shot markers such as the legacy automatic-domain import.
CREATE TABLE IF NOT EXISTS domain_scope_migration (
    key TEXT PRIMARY KEY,
    completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    details JSONB NOT NULL DEFAULT '{}'
);

CREATE OR REPLACE FUNCTION domain_scope_resolvers(resolver_id TEXT) RETURNS JSONB
LANGUAGE SQL STABLE AS $$
    SELECT CASE WHEN resolver_id = '' THEN '[]'::JSONB ELSE (
        SELECT jsonb_build_array(jsonb_build_object(
            'id', lower(btrim(r->>'id')), 'label', btrim(r->>'label'),
            'ip', host(btrim(r->>'ip')::INET), 'port', r->'port',
            'transport', lower(btrim(r->>'transport'))))
        FROM runtime_configuration c, LATERAL jsonb_array_elements(c.document->'resolvers') r
        WHERE c.namespace = 'dns_resolvers'
          AND lower(btrim(r->>'id')) = lower(resolver_id)
          AND COALESCE(r->>'enabled', 'true') = 'true'
        LIMIT 1
    ) END;
$$;

-- Build lookup maps once per task, rather than expanding a large config for
-- every DNS target. No persistent cache: edits and global exclusions take effect
-- in the current statement snapshot, including heartbeat and upload guards.
CREATE OR REPLACE FUNCTION domain_scope_allowed_names(config JSONB, candidates TEXT[]) RETURNS SETOF TEXT
LANGUAGE plpgsql STABLE AS $$
DECLARE
    suffixes JSONB;
    exclusions JSONB;
    network_domains BOOLEAN := COALESCE((config->>'network_domains')::BOOLEAN, FALSE);
    candidate TEXT;
    ancestor TEXT;
    dot INTEGER;
    allowed BOOLEAN;
BEGIN
    SELECT COALESCE(jsonb_object_agg(s, TRUE), '{}'::JSONB) INTO suffixes
        FROM jsonb_array_elements_text(config->'suffixes') s WHERE s IS NOT NULL;
    SELECT COALESCE(jsonb_object_agg(s, TRUE), '{}'::JSONB) INTO exclusions
        FROM jsonb_array_elements_text(config->'excluded_domains') s WHERE s IS NOT NULL;
    <<names>>
    FOREACH candidate IN ARRAY COALESCE(candidates, '{}'::TEXT[]) LOOP
        IF candidate IS NULL OR dns_domain_excluded(candidate) THEN CONTINUE; END IF;
        ancestor := candidate;
        allowed := network_domains;
        LOOP
            IF exclusions ? ancestor THEN CONTINUE names; END IF;
            allowed := allowed OR suffixes ? ancestor;
            dot := position('.' IN ancestor);
            EXIT WHEN dot = 0;
            ancestor := substring(ancestor FROM dot + 1);
        END LOOP;
        IF allowed THEN RETURN NEXT candidate; END IF;
    END LOOP;
    RETURN;
END;
$$;

CREATE OR REPLACE FUNCTION domain_scope_names_allowed(config JSONB, candidates TEXT[]) RETURNS BOOLEAN
LANGUAGE SQL STABLE AS $$
    SELECT count(*) = COALESCE(cardinality(candidates), 0)
    FROM domain_scope_allowed_names(config, candidates);
$$;

CREATE OR REPLACE FUNCTION domain_scope_name_allowed(config JSONB, candidate TEXT) RETURNS BOOLEAN
LANGUAGE SQL STABLE AS $$
    SELECT domain_scope_names_allowed(config, ARRAY[candidate]);
$$;

CREATE OR REPLACE FUNCTION domain_scope_ip_allowed(config JSONB, policy JSONB, ip INET) RETURNS BOOLEAN
LANGUAGE SQL IMMUTABLE AS $$
    SELECT COALESCE(policy->>'enabled' = 'true', FALSE)
        AND NOT (ip <<= '::ffff:0:0/96'::INET)
        AND EXISTS (SELECT 1 FROM jsonb_array_elements_text(config->'authorized_cidrs') n WHERE ip <<= n::INET)
        AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(config->'excluded_cidrs') n WHERE ip <<= n::INET)
        AND EXISTS (SELECT 1 FROM jsonb_array_elements_text(policy->'authorized_cidrs') n WHERE ip <<= n::INET)
        AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(policy->'excluded_cidrs') n WHERE ip <<= n::INET);
$$;

-- P1: roots found outside a scope. `auto_included`/`included` roots are also
-- present in domain_scope.config.included_roots (which feeds the SQL guards).
CREATE TABLE IF NOT EXISTS domain_related_root (
    scope_id UUID NOT NULL REFERENCES domain_scope(id) ON DELETE CASCADE,
    root TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'auto_included', 'included', 'ignored', 'revoked')),
    strong BOOLEAN NOT NULL DEFAULT FALSE,
    depth SMALLINT NOT NULL DEFAULT 1,
    passive_only BOOLEAN NOT NULL DEFAULT FALSE,
    reasons JSONB NOT NULL DEFAULT '[]',
    pending_reason TEXT,
    decided_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    decided_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scope_id, root)
);
CREATE INDEX IF NOT EXISTS domain_related_root_pending_idx
    ON domain_related_root (scope_id, strong DESC, updated_at) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS domain_related_root_auto_idx
    ON domain_related_root (scope_id, decided_at) WHERE status = 'auto_included';

CREATE OR REPLACE FUNCTION domain_scope_enum_name_allowed(scope UUID, candidate TEXT) RETURNS BOOLEAN
LANGUAGE SQL STABLE AS $$
    SELECT NOT EXISTS (
        SELECT 1 FROM domain_related_root r
        WHERE r.scope_id = scope AND r.status = 'auto_included' AND r.passive_only
          AND (candidate = r.root OR right(candidate, length(r.root) + 1) = '.' || r.root)
    );
$$;

-- A scope task stays valid only while its scope revision, mode and boundaries still allow it.
CREATE OR REPLACE FUNCTION domain_scope_task_enabled(task scan_task) RETURNS BOOLEAN
LANGUAGE SQL STABLE AS $$
    SELECT COALESCE((
        SELECT s.enabled AND s.deleted_at IS NULL
           AND u.disabled_at IS NULL AND u.deleted_at IS NULL
           AND s.revision::TEXT = task.generation_metadata #>> '{domain_scope,revision}'
           AND CASE WHEN task.task_kind = 'dns'
                AND task.generation_metadata #>> '{domain_scope,module}' = 'reverse_ptr' THEN
               -- PTR sweeps target reverse zones derived from the seed networks.
               task.generation_metadata #>> '{domain_scope,stage}' = 'enum'
               AND task.scan_profile = 'dns_enum'
               AND s.config->>'mode' <> 'paused'
               AND COALESCE(s.config #>> '{modules,reverse_ptr,enabled}', 'false') = 'true'
               AND jsonb_array_length(COALESCE(s.config->'networks', '[]'::JSONB)) > 0
               AND cardinality(task.dns_targets) > 0
               AND NOT EXISTS (
                   SELECT 1 FROM unnest(task.dns_targets) d
                   WHERE d !~ '\.(in-addr|ip6)\.arpa$' OR dns_domain_excluded(d)
               )
           WHEN task.task_kind = 'dns' AND task.scan_profile = 'dns_enum' THEN
               task.generation_metadata #>> '{domain_scope,stage}' = 'enum'
               AND s.config->>'mode' <> 'paused'
               AND (task.generation_metadata #>> '{domain_scope,module}') IN ('bruteforce', 'permutation')
               AND (s.config->'modules'->(task.generation_metadata #>> '{domain_scope,module}')->>'enabled') = 'true'
               AND cardinality(task.dns_targets) > 0
               AND domain_scope_names_allowed(s.config, task.dns_targets)
               AND NOT EXISTS (
                   SELECT 1 FROM unnest(task.dns_targets) d
                   WHERE NOT domain_scope_enum_name_allowed(s.id, d)
               )
               AND NOT EXISTS (
                   SELECT 1 FROM domain_related_root r
                   WHERE r.scope_id=s.id AND r.status='auto_included' AND r.passive_only
                     AND (
                         (substring(r.root FROM position('.' IN r.root) + 1) = ANY(task.dns_targets)
                          AND (task.scan_plan #> '{dns_enum,words}') ? split_part(r.root, '.', 1))
                         OR EXISTS (
                             SELECT 1 FROM jsonb_array_elements_text(COALESCE(task.scan_plan #> '{dns_enum,names}', '[]')) d
                             WHERE d = r.root OR right(d, length(r.root) + 1) = '.' || r.root
                         )
                     )
               )
           WHEN task.task_kind = 'dns' THEN
               s.config->>'mode' IN ('resolve', 'scan')
               AND cardinality(task.dns_targets) > 0
               AND domain_scope_names_allowed(s.config, task.dns_targets)
           ELSE
               s.config->>'mode' = 'scan' AND task.scan_profile = 'port_only'
               AND cardinality(task.task_target) > 0
               AND NOT EXISTS (
                   SELECT 1 FROM unnest(task.task_target) ip
                   WHERE NOT domain_scope_ip_allowed(s.config, (
                       SELECT document FROM runtime_configuration WHERE namespace = 'dns_follow_up'
                   ), ip)
               )
           END
        FROM domain_scope s JOIN users u ON u.id = s.owner_id
        WHERE s.id::TEXT = task.generation_metadata #>> '{domain_scope,scope_id}'
    ), FALSE);
$$;

-- Retired automatic-domain tasks cannot be reclaimed or accept new results.
CREATE OR REPLACE FUNCTION dns_scan_task_enabled(task scan_task) RETURNS BOOLEAN
LANGUAGE SQL STABLE AS $$
    SELECT NOT EXISTS (
        SELECT 1 FROM unnest(task.dns_targets) d WHERE dns_domain_excluded(d)
    ) AND NOT EXISTS (
        SELECT 1 FROM scan_task_lineage l JOIN scan_task p ON p.id=l.parent_task_id,
            LATERAL unnest(p.dns_targets) d
        WHERE l.child_task_id=task.id AND dns_domain_excluded(d)
    ) AND CASE WHEN task.generation_strategy = 'domain_scope'
        OR task.generation_metadata ? 'domain_scope' THEN
            task.generation_strategy = 'domain_scope' AND domain_scope_task_enabled(task)
    WHEN task.generation_strategy = 'automatic_domain'
        OR task.generation_metadata ? 'automatic_domain' THEN FALSE ELSE TRUE END;
$$;

CREATE OR REPLACE FUNCTION domain_scope_job_active(scope UUID, scope_revision BIGINT) RETURNS BOOLEAN
LANGUAGE SQL STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM domain_scope s JOIN users u ON u.id = s.owner_id
        WHERE s.id = scope AND s.revision = scope_revision AND s.enabled AND s.deleted_at IS NULL
          AND s.config->>'mode' <> 'paused'
          AND u.disabled_at IS NULL AND u.deleted_at IS NULL
    );
$$;

DO $$
DECLARE entry TEXT[]; trigger_name TEXT;
BEGIN
    FOREACH entry SLICE 1 IN ARRAY ARRAY[
        ['domain_scope','domain_scopes','id','owner_id'],
        ['domain_discovery_job','domain_scopes','scope_id','owner_id'],
        ['domain_scope_task','domain_scopes','scope_id','']
    ] LOOP
        trigger_name := 'resource_changed_' || entry[2];
        EXECUTE format('DROP TRIGGER IF EXISTS %I ON %I', trigger_name, entry[1]);
        EXECUTE format('CREATE TRIGGER %I AFTER INSERT OR UPDATE OR DELETE ON %I
            FOR EACH ROW EXECUTE FUNCTION notify_resource_change(%L,%L,%L)',
            trigger_name,entry[1],entry[2],entry[3],entry[4]);
    END LOOP;
END;
$$;

DO $$
DECLARE trigger_name TEXT := 'resource_changed_domain_related_roots';
BEGIN
    EXECUTE format('DROP TRIGGER IF EXISTS %I ON domain_related_root', trigger_name);
    EXECUTE format('CREATE TRIGGER %I AFTER INSERT OR UPDATE OR DELETE ON domain_related_root
        FOR EACH ROW EXECUTE FUNCTION notify_resource_change(%L,%L,%L)',
        trigger_name, 'domain_scopes', 'scope_id', '');
END;
$$;

-- P2: user-uploaded wordlists for active enumeration (content kept inline; the
-- small built-in list ships in the binary and has no row).
CREATE TABLE IF NOT EXISTS discovery_wordlist (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
    sha256 TEXT NOT NULL UNIQUE,
    line_count INTEGER NOT NULL,
    size_bytes BIGINT NOT NULL,
    content BYTEA NOT NULL,
    uploaded_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
