-- How many requests an organization's own AI provider gets at the same time
-- (docs/architecture/ai-triage.md, "Capacity"). NULL: the default of its kind,
-- so existing rows need no change. A new nullable column does not rewrite the
-- table.
ALTER TABLE tenant_ai_settings
    ADD COLUMN IF NOT EXISTS max_parallel smallint NULL
        CHECK (max_parallel IS NULL OR max_parallel BETWEEN 1 AND 100);

COMMENT ON COLUMN tenant_ai_settings.max_parallel IS 'Requests the own AI provider gets at the same time, over every API replica; NULL = the default of its kind (5, or 2 for an OpenAI-compatible server).';
