-- The queue of AI triage runs (docs/specs/ai-work-queue.md): the waiting rows of
-- ai_triage_results in an order, and the people who wait for them. No stored
-- row changes. The new columns are nullable or have a constant default, so the
-- table is not rewritten; a waiting row without a lane is given one by the
-- server when it is taken up. The indexes of ai_triage_results follow in files
-- of their own.
ALTER TABLE ai_triage_results
    ADD COLUMN IF NOT EXISTS lane          smallint    NULL,
    ADD COLUMN IF NOT EXISTS connection    text        NULL,
    ADD COLUMN IF NOT EXISTS due_at        timestamptz NULL,
    ADD COLUMN IF NOT EXISTS claimed_until timestamptz NULL,
    ADD COLUMN IF NOT EXISTS claims        integer     NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS failed_claims integer     NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS wait_reason   text        NULL;

COMMENT ON COLUMN ai_triage_results.lane IS 'While it waits: 1 one press, 2 several chosen, 3 automatic; NULL = from before the queue.';
COMMENT ON COLUMN ai_triage_results.connection IS 'The AI model connection whose places the run uses.';
COMMENT ON COLUMN ai_triage_results.claimed_until IS 'Until when the worker that runs it holds it without a sign of life.';
COMMENT ON COLUMN ai_triage_results.claims IS 'How often it was taken up; the number of the current holder.';
COMMENT ON COLUMN ai_triage_results.failed_claims IS 'How often its worker died.';

-- Who waits for a run. The run goes when its finding goes, and this with it.
CREATE TABLE IF NOT EXISTS ai_triage_waiters (
    run_id    uuid        NOT NULL REFERENCES ai_triage_results (id) ON DELETE CASCADE,
    tenant_id uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id   uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    lane      smallint    NOT NULL,
    asked_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_ai_triage_waiters_person ON ai_triage_waiters (tenant_id, user_id);

-- Findings automatic triage covers that found no room yet.
CREATE TABLE IF NOT EXISTS ai_triage_marks (
    tenant_id  uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    finding_id uuid        NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    marked_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, finding_id)
);

-- One row per connection: how many runs it started (the clock of the turns).
CREATE TABLE IF NOT EXISTS ai_queue_connections (
    connection text        PRIMARY KEY,
    started    bigint      NOT NULL DEFAULT 0
);

-- What an administrator stopped: a connection, or all AI work of an
-- organization ('org:' and its id).
CREATE TABLE IF NOT EXISTS ai_queue_pauses (
    scope     text        PRIMARY KEY,
    tenant_id uuid        NULL REFERENCES tenants (id) ON DELETE CASCADE,
    paused_at timestamptz NOT NULL DEFAULT now(),
    paused_by uuid        NULL REFERENCES users (id) ON DELETE SET NULL
);

-- When an organization (person = its own id), a person, or its automatic triage
-- (person = the zero id) was last served there.
CREATE TABLE IF NOT EXISTS ai_queue_turns (
    connection text   NOT NULL,
    tenant_id  uuid   NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    person     uuid   NOT NULL,
    served     bigint NOT NULL,
    PRIMARY KEY (connection, tenant_id, person)
);
