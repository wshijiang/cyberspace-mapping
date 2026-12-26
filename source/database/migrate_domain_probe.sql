-- 域名直连探测（domain_probe）与 DNS 域名绑定增量迁移脚本（可重复幂等执行）。

ALTER TABLE scan_task DROP CONSTRAINT IF EXISTS scan_task_profile_check;
ALTER TABLE scan_task ADD CONSTRAINT scan_task_profile_check
    CHECK (scan_profile IN (
        'legacy',
        'port_only',
        'service_inventory',
        'vulnerability_scan',
        'full_scan',
        'udp_inventory',
        'udp_passive',
        'dns_records',
        'dns_ports',
        'dns_full',
        'dns_enum',
        'dns_cdn_probe',
        'domain_probe'
    ));

ALTER TABLE scan_task DROP CONSTRAINT IF EXISTS scan_task_kind_check;
ALTER TABLE scan_task ADD CONSTRAINT scan_task_kind_check
    CHECK (task_kind IN ('ip', 'dns', 'domain_probe'));

CREATE TABLE IF NOT EXISTS dns_resolved_binding (
    id BIGSERIAL PRIMARY KEY,
    execution_id INT NOT NULL REFERENCES scan_task_execution(id) ON DELETE CASCADE,
    task_id INT NOT NULL REFERENCES scan_task(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    ip_address INET,
    record_source TEXT NOT NULL DEFAULT 'dns_a',
    cname_chain TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    svcb_hints JSONB NOT NULL DEFAULT '[]'::JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS uk_dns_resolved_binding_unique
    ON dns_resolved_binding (execution_id, domain, COALESCE(host(ip_address), ''), record_source);
CREATE INDEX IF NOT EXISTS idx_dns_resolved_binding_execution
    ON dns_resolved_binding (execution_id, domain);

CREATE TABLE IF NOT EXISTS domain_probe_generation (
    execution_id INT PRIMARY KEY REFERENCES scan_task_execution(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('succeeded', 'no_eligible_target', 'blocked_policy')),
    eligible_target_count INT NOT NULL DEFAULT 0,
    created_task_count INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE scan_result_batch DROP CONSTRAINT IF EXISTS scan_result_batch_protocol_version_check;
ALTER TABLE scan_result_batch ADD CONSTRAINT scan_result_batch_protocol_version_check
    CHECK (protocol_version IN (1, 2, 3, 4));
