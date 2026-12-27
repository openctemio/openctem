-- Who looked at an AI answer and left the finding as it is
-- (docs/specs/ai-question-results.md). One look counts for everybody. It goes
-- with the answer; when the person goes, that somebody looked stays.
CREATE TABLE IF NOT EXISTS ai_answer_looks (
    run_id    uuid        PRIMARY KEY REFERENCES ai_triage_results (id) ON DELETE CASCADE,
    tenant_id uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    person_id uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    looked_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ai_answer_looks_tenant ON ai_answer_looks (tenant_id);
CREATE INDEX IF NOT EXISTS idx_ai_answer_looks_person ON ai_answer_looks (person_id) WHERE person_id IS NOT NULL;
