-- Verdict revisions of a CI run and re-judging on a decision
-- (docs/rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md, amendment "Verdict
-- revisions"; docs/architecture/ci-gate-rejudge.md). Additive: new columns
-- with defaults (no table rewrite, no backfill), three new tables, and the
-- durable job kind that carries a re-judge. Runs judged before this
-- migration have no snapshot and are never re-judged.

-- What the run's verdict was computed with besides its findings and their
-- decisions (policy as applied, baseline comparison, the run's own failures),
-- so a re-judge reuses it and only the decisions differ. NULL for runs
-- judged before this migration and for the sweeper's "not judged" verdict.
ALTER TABLE ci_runs ADD COLUMN IF NOT EXISTS policy_snapshot jsonb;
-- The CI job that asked for the verdict, from the signed token it exchanged
-- (GitLab job id, GitHub check run id); '' when unknown.
ALTER TABLE ci_runs ADD COLUMN IF NOT EXISTS gate_job_id varchar(64) NOT NULL DEFAULT '';
-- The revision ci_runs.verdict holds (0: judged before revisions existed,
-- read as revision 1).
ALTER TABLE ci_runs ADD COLUMN IF NOT EXISTS verdict_revision integer NOT NULL DEFAULT 0;
-- When the platform last revised the verdict (NULL: never).
ALTER TABLE ci_runs ADD COLUMN IF NOT EXISTS verdict_revised_at timestamptz;
-- The highest revision whose gate job the platform retried on GitLab, so a
-- revision retries its gate job at most once.
ALTER TABLE ci_runs ADD COLUMN IF NOT EXISTS gate_job_retried_revision integer NOT NULL DEFAULT 0;

-- Every verdict of a run, in order. Revision 1 is the first verdict; a
-- re-judge appends the next one, and so does a fresh attempt of a scan job.
-- Rows never change (trigger below); they go with their run.
CREATE TABLE IF NOT EXISTS ci_run_verdicts (
    tenant_id    uuid        NOT NULL,
    run_id       uuid        NOT NULL,
    revision     integer     NOT NULL,
    verdict      varchar(10) NOT NULL,
    detail       jsonb       NOT NULL,
    -- evaluate: a CI job asked for the verdict; decision: the platform
    -- re-judged the stored run (a decision, a re-run of the check, or an
    -- owner releasing a held reopen).
    cause        varchar(20) NOT NULL,
    -- The findings (or the suppression rule) whose decisions changed the
    -- verdict, and the people who made them.
    decision_ids uuid[]      NOT NULL DEFAULT '{}',
    actor_ids    uuid[]      NOT NULL DEFAULT '{}',
    -- The re-judge this revision belongs to turned the commit's check from
    -- failing to passing (reopened the merge request); serious: a secret, a
    -- known-exploited or a critical finding blocked it. The circuit breaker
    -- counts serious reopens per person.
    reopened     boolean     NOT NULL DEFAULT false,
    serious      boolean     NOT NULL DEFAULT false,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT pk_ci_run_verdicts PRIMARY KEY (tenant_id, run_id, revision),
    CONSTRAINT fk_ci_run_verdicts_run FOREIGN KEY (tenant_id, run_id)
        REFERENCES ci_runs (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_ci_run_verdicts_revision CHECK (revision >= 1),
    CONSTRAINT chk_ci_run_verdicts_verdict CHECK (verdict IN ('pass', 'fail')),
    CONSTRAINT chk_ci_run_verdicts_cause CHECK (cause IN ('evaluate', 'decision'))
);

-- Serious reopens in the last hour (circuit breaker).
CREATE INDEX IF NOT EXISTS idx_ci_run_verdicts_reopened
    ON ci_run_verdicts (tenant_id, created_at) WHERE reopened AND serious;

COMMENT ON TABLE ci_run_verdicts IS
    'Verdict revisions of a CI run (RFC-077): revision 1 is the first verdict, later ones come from platform re-judges or a fresh attempt. Append-only.';

CREATE OR REPLACE FUNCTION ci_run_verdicts_append_only() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    RAISE EXCEPTION 'a CI run verdict revision never changes (run %, revision %)', OLD.run_id, OLD.revision
        USING ERRCODE = 'check_violation';
END;
$$;

COMMENT ON FUNCTION ci_run_verdicts_append_only() IS
    'BEFORE UPDATE on ci_run_verdicts: a verdict revision, the first verdict included, is never rewritten.';

DROP TRIGGER IF EXISTS trigger_ci_run_verdicts_append_only ON ci_run_verdicts;
CREATE TRIGGER trigger_ci_run_verdicts_append_only
    BEFORE UPDATE ON ci_run_verdicts
    FOR EACH ROW EXECUTE FUNCTION ci_run_verdicts_append_only();

-- A revision is deleted only with its run (the foreign key's cascade: the
-- run's retention or the tenant's deletion), never on its own. The cascade
-- runs inside the foreign key's trigger, so it arrives at depth 2 or more.
CREATE OR REPLACE FUNCTION ci_run_verdicts_delete_with_run() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF pg_trigger_depth() <= 1 THEN
        RAISE EXCEPTION 'a CI run verdict revision is deleted only with its run (run %, revision %)', OLD.run_id, OLD.revision
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN OLD;
END;
$$;

COMMENT ON FUNCTION ci_run_verdicts_delete_with_run() IS
    'BEFORE DELETE on ci_run_verdicts: only the cascade from the run (or its tenant) deletes a revision.';

DROP TRIGGER IF EXISTS trigger_ci_run_verdicts_delete_with_run ON ci_run_verdicts;
CREATE TRIGGER trigger_ci_run_verdicts_delete_with_run
    BEFORE DELETE ON ci_run_verdicts
    FOR EACH ROW EXECUTE FUNCTION ci_run_verdicts_delete_with_run();

-- Whether a final decision in the platform re-judges the organization's
-- blocked merge requests (on by default).
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS ci_reopen_on_decision boolean NOT NULL DEFAULT true;

-- Circuit breaker: a person whose decisions reopened more merge requests
-- with a serious blocking reason than the hourly limit. While paused
-- (resumed_at NULL) their reopens are held (ci_reopen_holds); an owner
-- resumes them, which releases the holds and restarts the count.
CREATE TABLE IF NOT EXISTS ci_reopen_pauses (
    tenant_id  uuid        NOT NULL,
    user_id    uuid        NOT NULL,
    paused_at  timestamptz NOT NULL DEFAULT now(),
    reopens    integer     NOT NULL,
    resumed_at timestamptz,
    resumed_by uuid,
    CONSTRAINT pk_ci_reopen_pauses PRIMARY KEY (tenant_id, user_id),
    CONSTRAINT fk_ci_reopen_pauses_tenant FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
);

COMMENT ON TABLE ci_reopen_pauses IS
    'People whose decisions reopened more blocked merge requests than the hourly limit; while resumed_at is NULL their reopens are held until an owner resumes them.';

-- Reopens held by the circuit breaker, never dropped: the commit of a pull
-- or merge request whose check a paused person's decision would turn green.
-- While a commit has a hold, no re-judge reopens it. An owner resuming the
-- person releases the holds as re-judge jobs.
CREATE TABLE IF NOT EXISTS ci_reopen_holds (
    tenant_id           uuid        NOT NULL,
    user_id             uuid        NOT NULL,
    repository_asset_id uuid        NOT NULL,
    pull_request        varchar(64) NOT NULL,
    commit_sha          varchar(64) NOT NULL,
    -- A run on the commit: the subject of the re-judge a release queues.
    run_id              uuid        NOT NULL,
    held_at             timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT pk_ci_reopen_holds PRIMARY KEY (tenant_id, user_id, repository_asset_id, pull_request, commit_sha),
    CONSTRAINT fk_ci_reopen_holds_run FOREIGN KEY (tenant_id, run_id)
        REFERENCES ci_runs (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ci_reopen_holds_commit
    ON ci_reopen_holds (tenant_id, repository_asset_id, commit_sha);

COMMENT ON TABLE ci_reopen_holds IS
    'Merge request reopens held by the circuit breaker until an owner resumes the person (never dropped).';

-- The durable job that re-judges after a decision.
ALTER TABLE durable_jobs DROP CONSTRAINT IF EXISTS chk_durable_jobs_kind;
ALTER TABLE durable_jobs ADD CONSTRAINT chk_durable_jobs_kind
    CHECK (kind IN ('jira_status_sync', 'github_status_sync', 'invitation_email', 'ci_rejudge'));
