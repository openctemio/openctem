-- The index the search of an organization's audit log reads. The older one stays
-- until this one is there. After a build that was cut off, the next run drops the
-- unfinished index and builds it again.
--
-- Live impact: built CONCURRENTLY, entries are written and read meanwhile.
CREATE INDEX CONCURRENTLY idx_audit_logs_words ON audit_logs USING gin (
    audit_log_words(message, resource_name, actor_email, action, resource_type, metadata)
);
