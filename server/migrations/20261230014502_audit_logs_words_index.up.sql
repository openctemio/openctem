-- The index the search of an organization's audit log reads. The older one stays
-- until this one is there. No IF NOT EXISTS: a build that was cut off leaves an
-- index that finds nothing, and a second try has to say so instead of passing
-- over it (drop idx_audit_logs_words, then run the migrations again).
--
-- Live impact: built CONCURRENTLY, entries are written and read meanwhile.
CREATE INDEX CONCURRENTLY idx_audit_logs_words ON audit_logs USING gin (
    audit_log_words(message, resource_name, actor_email, action, resource_type, metadata)
);
