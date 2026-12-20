ALTER TABLE api_credential ADD COLUMN IF NOT EXISTS auth_kind TEXT NOT NULL DEFAULT 'api_key';
ALTER TABLE api_credential ALTER COLUMN secret_hash DROP NOT NULL;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='api_credential'::regclass AND conname='api_credential_auth_kind_check') THEN
        ALTER TABLE api_credential ADD CONSTRAINT api_credential_auth_kind_check
            CHECK ((auth_kind='api_key' AND secret_hash IS NOT NULL)
                OR (auth_kind='oauth' AND secret_hash IS NULL));
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS api_oauth_binding (
    id UUID PRIMARY KEY,
    client_id INT NOT NULL REFERENCES api_client(id),
    credential_id UUID REFERENCES api_credential(id),
    issuer TEXT NOT NULL,
    audience TEXT NOT NULL,
    external_client_id TEXT NOT NULL,
    machine_subject TEXT NOT NULL,
    scopes TEXT[] NOT NULL,
    ip_allowlist TEXT[] NOT NULL DEFAULT '{}',
    expires_at TIMESTAMPTZ NOT NULL,
    requested_by INT NOT NULL REFERENCES users(id),
    approved_by INT REFERENCES users(id),
    requested_policy_revision BIGINT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (status<>'active' OR (credential_id IS NOT NULL AND approved_by IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS api_oauth_client_identity
    ON api_oauth_binding(issuer,audience,external_client_id) WHERE status <> 'revoked';
CREATE INDEX IF NOT EXISTS api_oauth_bindings_client ON api_oauth_binding(client_id,created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS api_oauth_bindings_credential
    ON api_oauth_binding(credential_id) WHERE credential_id IS NOT NULL;
