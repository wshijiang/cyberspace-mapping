-- User search history for personal profile and admin user inspection.
CREATE TABLE IF NOT EXISTS user_search_history (
    id BIGSERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    query TEXT NOT NULL,
    search_type TEXT NOT NULL DEFAULT 'advanced',
    result_count BIGINT,
    took_ms INTEGER,
    source_ip INET,
    request_id TEXT,
    user_agent TEXT,
    client_device JSONB,
    timing_details JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE user_search_history ADD COLUMN IF NOT EXISTS source_ip INET;
ALTER TABLE user_search_history ADD COLUMN IF NOT EXISTS request_id TEXT;
ALTER TABLE user_search_history ADD COLUMN IF NOT EXISTS user_agent TEXT;
ALTER TABLE user_search_history ADD COLUMN IF NOT EXISTS client_device JSONB;
ALTER TABLE user_search_history ADD COLUMN IF NOT EXISTS timing_details JSONB;

CREATE INDEX IF NOT EXISTS idx_user_search_history_user_time
    ON user_search_history (user_id, created_at DESC, id DESC);
