CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_tenant_priority_sort
    ON findings (
        tenant_id,
        priority_class,
        (CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 WHEN 'info' THEN 5 ELSE 6 END),
        created_at DESC
    );
