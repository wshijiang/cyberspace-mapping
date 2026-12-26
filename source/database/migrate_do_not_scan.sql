CREATE TABLE IF NOT EXISTS do_not_scan_request (
    id UUID PRIMARY KEY,
    title TEXT NOT NULL,
    ip_targets TEXT[] NOT NULL DEFAULT '{}',
    domain_targets TEXT[] NOT NULL DEFAULT '{}',
    contact_email TEXT NOT NULL,
    user_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    source_ip INET,
    user_agent TEXT,
    request_id TEXT,
    reviewed_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    reviewed_by_username TEXT,
    review_note TEXT,
    reviewed_at TIMESTAMPTZ,
    applied_cidrs TEXT[] NOT NULL DEFAULT '{}',
    applied_domains TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT do_not_scan_request_status_check
        CHECK (status IN ('pending', 'approved', 'rejected')),
    CONSTRAINT do_not_scan_request_user_type_check
        CHECK (user_type IN ('personal', 'enterprise', 'isp', 'government_education', 'security_researcher', 'other')),
    CONSTRAINT do_not_scan_request_has_target_check
        CHECK (cardinality(ip_targets) > 0 OR cardinality(domain_targets) > 0)
);

CREATE INDEX IF NOT EXISTS idx_do_not_scan_request_status_created
    ON do_not_scan_request (status, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_do_not_scan_request_created
    ON do_not_scan_request (created_at DESC, id DESC);
