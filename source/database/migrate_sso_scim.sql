CREATE TABLE IF NOT EXISTS sso_scim_settings (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    allow_profile_sync BOOLEAN NOT NULL DEFAULT TRUE,
    ip_allowlist CIDR[] NOT NULL DEFAULT ARRAY[]::CIDR[],
    token_hash TEXT,
    token_prefix TEXT,
    token_created_at TIMESTAMPTZ,
    token_last_used_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by_user_id INT REFERENCES users(id),
    CHECK (cardinality(ip_allowlist) <= 64)
);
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
