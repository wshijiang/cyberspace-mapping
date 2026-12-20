ALTER TABLE session ADD COLUMN IF NOT EXISTS sso_configuration_verified_until TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS sso_client_secret (
    version BIGINT PRIMARY KEY CHECK (version > 1),
    ciphertext BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO runtime_configuration (namespace, document)
VALUES ('sso', '{"document":null,"secret_version":null}')
ON CONFLICT (namespace) DO NOTHING;

INSERT INTO runtime_configuration_revision (namespace, revision, schema_version, document, change_reason)
VALUES ('sso', 1, 1, '{"document":null,"secret_version":null}', 'initial disabled SSO draft')
ON CONFLICT (namespace, revision) DO NOTHING;
