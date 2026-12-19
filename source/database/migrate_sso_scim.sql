CREATE TABLE IF NOT EXISTS sso_scim_settings (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    allow_profile_sync BOOLEAN NOT NULL DEFAULT TRUE,
    allow_access_sync BOOLEAN NOT NULL DEFAULT TRUE,
    ip_allowlist CIDR[] NOT NULL DEFAULT ARRAY[]::CIDR[],
    ip_group_ids UUID[] NOT NULL DEFAULT ARRAY[]::UUID[],
    role_mappings JSONB NOT NULL DEFAULT '[]'::jsonb,
    token_hash TEXT,
    token_prefix TEXT,
    token_created_at TIMESTAMPTZ,
    token_last_used_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by_user_id INT REFERENCES users(id),
    CHECK (cardinality(ip_allowlist) <= 64)
);
ALTER TABLE sso_scim_settings
    ADD COLUMN IF NOT EXISTS ip_group_ids UUID[] NOT NULL DEFAULT ARRAY[]::UUID[];
ALTER TABLE sso_scim_settings
    ADD COLUMN IF NOT EXISTS allow_access_sync BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE sso_scim_settings
    ADD COLUMN IF NOT EXISTS role_mappings JSONB NOT NULL DEFAULT '[]'::jsonb;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'sso_scim_settings'::regclass
          AND conname = 'sso_scim_settings_ip_group_ids_size_check'
    ) THEN
        ALTER TABLE sso_scim_settings
            ADD CONSTRAINT sso_scim_settings_ip_group_ids_size_check
            CHECK (cardinality(ip_group_ids) <= 50 AND array_position(ip_group_ids, NULL) IS NULL);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'sso_scim_settings'::regclass
          AND conname = 'sso_scim_settings_role_mappings_check'
    ) THEN
        ALTER TABLE sso_scim_settings
            ADD CONSTRAINT sso_scim_settings_role_mappings_check
            CHECK (jsonb_typeof(role_mappings) = 'array' AND jsonb_array_length(role_mappings) <= 64);
    END IF;
END $$;
INSERT INTO sso_scim_settings(singleton) VALUES(TRUE) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS scim_user (
    user_id INT NOT NULL REFERENCES users(id),
    issuer TEXT NOT NULL,
    external_id TEXT,
    provisioned_by_scim BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, issuer)
);
CREATE UNIQUE INDEX IF NOT EXISTS scim_user_issuer_external_id
    ON scim_user(issuer, external_id) WHERE external_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS scim_user_issuer ON scim_user(issuer);

CREATE TABLE IF NOT EXISTS scim_group (
    id UUID PRIMARY KEY,
    issuer TEXT NOT NULL,
    external_id TEXT,
    display_name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS scim_group_issuer_display_name
    ON scim_group(issuer, lower(display_name));
CREATE UNIQUE INDEX IF NOT EXISTS scim_group_issuer_external_id
    ON scim_group(issuer, external_id) WHERE external_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS scim_group_member (
    group_id UUID NOT NULL REFERENCES scim_group(id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX IF NOT EXISTS scim_group_member_user ON scim_group_member(user_id);
