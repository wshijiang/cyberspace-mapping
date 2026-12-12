-- Account-owned reusable configuration. An all-users group stores no members.
CREATE TABLE IF NOT EXISTS user_config_group (
    id UUID PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('ip','asn','country','port','user')),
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
