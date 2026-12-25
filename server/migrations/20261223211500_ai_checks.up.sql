-- An AI check of many findings (docs/specs/ai-check-findings.md). New tables
-- only: no stored row changes.
CREATE TABLE IF NOT EXISTS ai_checks (
    id            uuid        PRIMARY KEY,
    tenant_id     uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    started_by    uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    taken_over_by uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    state         text        NOT NULL DEFAULT 'preparing'
        CHECK (state IN ('preparing', 'ready', 'in_line', 'trial', 'review', 'running', 'done', 'stopped')),
    held          text        NULL,
    held_since    timestamptz NULL,
    try_at        timestamptz NULL,
    refusing_since timestamptz NULL,
    continued_at  timestamptz NULL,
    slow_since    timestamptz NULL,
    careful_since timestamptz NULL,
    last_ends     text        NOT NULL DEFAULT '',
    away_since    timestamptz NULL,
    seen_at       timestamptz NOT NULL DEFAULT now(),
    level         text        NOT NULL DEFAULT 'advise' CHECK (level IN ('advise', 'prepare')),
    again         boolean     NOT NULL DEFAULT false,
    without_proof boolean     NOT NULL DEFAULT false,
    first_seen    boolean     NOT NULL DEFAULT false,
    connection    text        NULL,
    model         text        NULL,
    sends         text        NULL,
    prepared_with text        NULL,
    kinds         text[]      NOT NULL DEFAULT '{}',
    limit_tokens  bigint      NOT NULL DEFAULT 0 CHECK (limit_tokens >= 0),
    used_tokens   bigint      NOT NULL DEFAULT 0,
    hours_from    smallint    NULL CHECK (hours_from BETWEEN 0 AND 1440),
    hours_to      smallint    NULL CHECK (hours_to BETWEEN 0 AND 1440),
    hours_zone    text        NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    lined_up_at   timestamptz NULL,
    started_at    timestamptz NULL,
    ended_at      timestamptz NULL,
    CHECK ((hours_from IS NULL) = (hours_to IS NULL) AND (hours_from IS NULL) = (hours_zone IS NULL))
);
COMMENT ON COLUMN ai_checks.limit_tokens IS '0 = not set yet; it does not start without one.';
COMMENT ON COLUMN ai_checks.held IS 'Why it stands still; NULL = it does not.';
COMMENT ON COLUMN ai_checks.continued_at IS 'When a person last continued it; what ended before does not make it stand still.';
COMMENT ON COLUMN ai_checks.try_at IS 'When the connection that refused is asked a small question again.';
COMMENT ON COLUMN ai_checks.refusing_since IS 'Since when the connection refuses and has answered nothing, also over the tries in between.';
COMMENT ON COLUMN ai_checks.away_since IS 'Since when the model has not answered, also over the tries in between.';
COMMENT ON COLUMN ai_checks.seen_at IS 'When somebody who may run it last opened its page or acted on it; a page that reads by itself does not count.';
COMMENT ON COLUMN ai_checks.careful_since IS 'When the model last answered too few questions; few are asked at once until it is steady, or for two hours.';
COMMENT ON COLUMN ai_checks.last_ends IS 'How the last 20 questions that were asked ended, the oldest first: a answered, f not usable, x no answer.';
COMMENT ON COLUMN ai_checks.again IS 'Ask also for findings whose last answer still holds.';
COMMENT ON COLUMN ai_checks.without_proof IS 'Ask also about findings of which no code and no output of the scanner is stored.';
COMMENT ON COLUMN ai_checks.first_seen IS 'A person has continued after the first part of the rest.';
COMMENT ON COLUMN ai_checks.sends IS 'What may be sent to the connection, as it was in the trial.';
COMMENT ON COLUMN ai_checks.prepared_with IS 'What may be sent and where, when the questions and the estimate were made; another one later: they are made again.';
COMMENT ON COLUMN ai_checks.kinds IS 'The kinds of findings a person let run after the trial.';
-- One check of an organization runs at a time.
CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_checks_running
    ON ai_checks (tenant_id) WHERE state IN ('trial', 'review', 'running');
CREATE INDEX IF NOT EXISTS idx_ai_checks_tenant ON ai_checks (tenant_id, created_at DESC);

-- The small question to a connection that refused: one for all checks that use it.
CREATE TABLE IF NOT EXISTS ai_connection_tries (
    connection text        PRIMARY KEY,
    tried_at   timestamptz NOT NULL,
    answered   boolean     NULL,
    away       boolean     NOT NULL DEFAULT false,
    next_at    timestamptz NOT NULL
);
COMMENT ON TABLE ai_connection_tries IS 'The last small question to a connection that refused an AI check. No data of an organization; the connection of the platform is shared.';
COMMENT ON COLUMN ai_connection_tries.answered IS 'NULL = being asked.';
COMMENT ON COLUMN ai_connection_tries.away IS 'Nobody was there to refuse: it is down, or gave no answer in time.';

-- A question: one call for findings that are equal for the model.
CREATE TABLE IF NOT EXISTS ai_check_questions (
    id        uuid        PRIMARY KEY,
    check_id  uuid        NOT NULL REFERENCES ai_checks (id) ON DELETE CASCADE,
    tenant_id uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    key       text        NOT NULL,
    place     integer     NOT NULL,
    in_trial  boolean     NOT NULL DEFAULT false,
    state     text        NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'asked', 'answered', 'failed')),
    run_id    uuid        NULL REFERENCES ai_triage_results (id) ON DELETE SET NULL,
    failures  smallint    NOT NULL DEFAULT 0,
    refused   smallint    NOT NULL DEFAULT 0,
    strikes   smallint    NOT NULL DEFAULT 0,
    ask_from  timestamptz NULL,
    excused_since timestamptz NULL,
    tokens    integer     NOT NULL DEFAULT 0,
    outcome   text        NULL,
    ended_at  timestamptz NULL,
    UNIQUE (check_id, key)
);
COMMENT ON COLUMN ai_check_questions.failures IS 'Failed answers; a run that never reached the model is not one.';
COMMENT ON COLUMN ai_check_questions.tokens IS 'Estimated before it is asked, the second question included.';
COMMENT ON COLUMN ai_check_questions.refused IS 'How often in a row the connection refused it.';
COMMENT ON COLUMN ai_check_questions.strikes IS 'How often it got an error or no answer in time while others were answered.';
COMMENT ON COLUMN ai_check_questions.ask_from IS 'Not asked again before this; NULL = at its place.';
COMMENT ON COLUMN ai_check_questions.excused_since IS 'Since when its ends are the fault of the connection; NULL = they never were.';
CREATE INDEX IF NOT EXISTS idx_ai_check_questions_next ON ai_check_questions (check_id, in_trial DESC, place) WHERE state = 'waiting';
CREATE INDEX IF NOT EXISTS idx_ai_check_questions_ended ON ai_check_questions (check_id, ended_at DESC) WHERE ended_at IS NOT NULL;
-- Two checks can wait for the same run of a finding.
CREATE INDEX IF NOT EXISTS idx_ai_check_questions_run ON ai_check_questions (run_id) WHERE run_id IS NOT NULL;

-- What a person decided about findings of a group. The dismissal itself is the
-- existing one of several findings (bulk_id), with its approvals and its undo.
CREATE TABLE IF NOT EXISTS ai_check_decisions (
    id         uuid        PRIMARY KEY,
    check_id   uuid        NOT NULL REFERENCES ai_checks (id) ON DELETE CASCADE,
    tenant_id  uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    tool       text        NOT NULL,
    check_name text        NOT NULL,
    parameter  text        NOT NULL DEFAULT '',
    verdict    text        NOT NULL,
    group_key  text        NOT NULL,
    reason_key text        NULL,
    token      text        NOT NULL,
    choice     text        NOT NULL,
    person     uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    bulk_id    uuid        NULL,
    counts     jsonb       NOT NULL DEFAULT '{}',
    decided_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_check_decisions_check ON ai_check_decisions (check_id, decided_at DESC);
COMMENT ON COLUMN ai_check_decisions.finished_at IS 'NULL = it was not carried out to the end; after ten minutes others can decide the findings.';
CREATE INDEX IF NOT EXISTS idx_ai_check_decisions_group ON ai_check_decisions (check_id, group_key, decided_at DESC);

-- The findings of a check, chosen once.
CREATE TABLE IF NOT EXISTS ai_check_findings (
    check_id    uuid        NOT NULL REFERENCES ai_checks (id) ON DELETE CASCADE,
    finding_id  uuid        NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    tenant_id   uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    question_id uuid        NULL REFERENCES ai_check_questions (id) ON DELETE SET NULL,
    kind        text        NULL,
    tool        text        NULL,
    check_name  text        NULL,
    parameter   text        NOT NULL DEFAULT '',
    in_trial    boolean     NOT NULL DEFAULT false,
    left_out    text        NULL,
    input       text        NULL,
    this_only   boolean     NOT NULL DEFAULT false,
    no_ground   text        NULL CHECK (no_ground IN ('evidence_off', 'data_level', 'not_recorded', 'too_few_lines', 'never', 'value_hidden')),
    run_id      uuid        NULL REFERENCES ai_triage_results (id) ON DELETE SET NULL,
    verdict     text        NULL CHECK (verdict IN ('real', 'likely_false_positive', 'cannot_tell')),
    why         text        NULL,
    reason_key  text        NULL,
    answered_at timestamptz NULL,
    decision_id uuid        NULL REFERENCES ai_check_decisions (id) ON DELETE SET NULL,
    PRIMARY KEY (check_id, finding_id)
);
COMMENT ON COLUMN ai_check_findings.left_out IS 'Why it is not asked; NULL = it is.';
COMMENT ON COLUMN ai_check_findings.parameter IS 'The weak parameter of a web finding, place and name; findings with different ones are never decided together.';
COMMENT ON COLUMN ai_check_findings.no_ground IS 'Why its answer cannot be a likely false positive, as prepared; NULL = it can.';
COMMENT ON COLUMN ai_check_findings.this_only IS 'Its answer is not used again in a later check: what the finding is about is not clear, or its value is hidden.';
COMMENT ON COLUMN ai_check_findings.input IS 'What was sent for it and its identity, as a hash: another one later means that it has changed.';
CREATE INDEX IF NOT EXISTS idx_ai_check_findings_finding ON ai_check_findings (finding_id);
CREATE INDEX IF NOT EXISTS idx_ai_check_findings_question ON ai_check_findings (question_id);
CREATE INDEX IF NOT EXISTS idx_ai_check_findings_run ON ai_check_findings (run_id);
CREATE INDEX IF NOT EXISTS idx_ai_check_findings_decision ON ai_check_findings (decision_id) WHERE decision_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_ai_check_findings_group ON ai_check_findings (check_id, verdict, tool, check_name, parameter);

-- What people did with a finding of a check: judged it in the trial, opened it.
CREATE TABLE IF NOT EXISTS ai_check_judgements (
    check_id   uuid        NOT NULL,
    finding_id uuid        NOT NULL,
    tenant_id  uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    judgement  text        NOT NULL CHECK (judgement IN ('real', 'likely_false_positive', 'cannot_tell')),
    person     uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    judged_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (check_id, finding_id),
    FOREIGN KEY (check_id, finding_id) REFERENCES ai_check_findings (check_id, finding_id) ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE TABLE IF NOT EXISTS ai_check_opened (
    check_id   uuid        NOT NULL,
    finding_id uuid        NOT NULL,
    person     uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    tenant_id  uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    opened_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (check_id, finding_id, person),
    FOREIGN KEY (check_id, finding_id) REFERENCES ai_check_findings (check_id, finding_id) ON DELETE CASCADE ON UPDATE CASCADE
);

-- The e-mails about a check: one row for each event that was tried. A table of
-- its own, so an older version of the server never reads them.
CREATE TABLE IF NOT EXISTS ai_check_mails (
    check_id   uuid        NOT NULL REFERENCES ai_checks (id) ON DELETE CASCADE,
    tenant_id  uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    event      text        NOT NULL CHECK (event IN ('trial_waits', 'stands_still', 'budget', 'model_away', 'done')),
    occurrence text        NOT NULL,
    attempts   smallint    NOT NULL DEFAULT 0,
    taken_at   timestamptz NOT NULL DEFAULT now(),
    sent_at    timestamptz NULL,
    closed_at  timestamptz NULL,
    PRIMARY KEY (check_id, event, occurrence)
);
CREATE INDEX IF NOT EXISTS idx_ai_check_mails_tenant ON ai_check_mails (tenant_id);
COMMENT ON COLUMN ai_check_mails.occurrence IS 'Which one of its kind: since when it stands, or the UTC month of a budget.';
COMMENT ON COLUMN ai_check_mails.closed_at IS 'Sent, or not for this person; NULL = it is tried again.';

-- The answer the platform keeps for a run, of a check.
CREATE TABLE IF NOT EXISTS ai_triage_verdicts (
    run_id     uuid        PRIMARY KEY REFERENCES ai_triage_results (id) ON DELETE CASCADE,
    tenant_id  uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    verdict    text        NOT NULL CHECK (verdict IN ('real', 'likely_false_positive', 'cannot_tell')),
    why        text        NULL,
    reasons    jsonb       NOT NULL DEFAULT '[]',
    missing    jsonb       NOT NULL DEFAULT '[]',
    cut        jsonb       NOT NULL DEFAULT '[]',
    second     text        NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ai_triage_verdicts_tenant ON ai_triage_verdicts (tenant_id);

-- The monthly tokens a platform administrator set for an organization.
CREATE TABLE IF NOT EXISTS ai_budget_limits (
    tenant_id      uuid        PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    monthly_tokens bigint      NOT NULL CHECK (monthly_tokens >= 0),
    set_by         uuid        NULL,
    set_at         timestamptz NOT NULL DEFAULT now()
);
COMMENT ON COLUMN ai_budget_limits.monthly_tokens IS '0 = no limit.';
COMMENT ON COLUMN ai_budget_limits.set_by IS 'A platform administrator; those are not in users.';
