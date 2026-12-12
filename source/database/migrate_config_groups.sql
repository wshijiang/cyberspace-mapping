-- Account-owned reusable configuration. An all-users group stores no members.
CREATE TABLE IF NOT EXISTS user_config_group (
    id UUID PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CONSTRAINT user_config_group_kind_check
        CHECK (kind IN ('ip','domain','asn','country','port','user')),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    description TEXT NOT NULL DEFAULT '' CHECK (char_length(description) <= 500),
    entries JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(entries) = 'array' AND jsonb_array_length(entries) <= 2000),
    user_mode TEXT CHECK (user_mode IN ('all','selected')),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK ((kind = 'user' AND user_mode IS NOT NULL AND entries = '[]'::JSONB)
        OR (kind <> 'user' AND user_mode IS NULL AND jsonb_array_length(entries) > 0))
);
-- Upgrade the original five-type constraint once, preserving existing groups.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'user_config_group'::regclass
          AND conname = 'user_config_group_kind_check'
          AND pg_get_constraintdef(oid) NOT LIKE '%''domain''%'
    ) THEN
        ALTER TABLE user_config_group DROP CONSTRAINT user_config_group_kind_check;
        ALTER TABLE user_config_group ADD CONSTRAINT user_config_group_kind_check
            CHECK (kind IN ('ip','domain','asn','country','port','user'));
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS user_config_group_owner_kind_name
    ON user_config_group(owner_id, kind, lower(name));
CREATE INDEX IF NOT EXISTS user_config_group_owner_page
    ON user_config_group(owner_id, created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS user_config_group_member (
    group_id UUID NOT NULL REFERENCES user_config_group(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX IF NOT EXISTS user_config_group_member_user ON user_config_group_member(user_id);
