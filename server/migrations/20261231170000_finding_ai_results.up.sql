-- What an AI concluded about a finding, whichever AI it was: an application a
-- person connected, work handed to it, or the built-in AI
-- (docs/specs/ai-acts.md, R27 to R33). A finding has one current conclusion.
-- Rows are added and ended, never deleted. A row changes nothing of its finding.
SET LOCAL lock_timeout = '2s';

CREATE TABLE finding_ai_results (
    id           uuid         NOT NULL DEFAULT uuid_generate_v7(),
    tenant_id    uuid         NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    finding_id   uuid         NOT NULL,
    source       varchar(16)  NOT NULL,
    comment_id   uuid         NULL REFERENCES finding_comments (id) ON DELETE SET NULL,
    run_id       uuid         NULL,
    turn         integer      NULL,
    triage_id    uuid         NULL REFERENCES ai_triage_results (id) ON DELETE CASCADE,
    result       varchar(24)  NOT NULL,
    needs        text[]       NOT NULL DEFAULT '{}',
    known_by     varchar(12)  NULL,
    new_evidence varchar(16)  NULL,
    answers_id   uuid         NULL,
    disputes     boolean      NOT NULL DEFAULT false,
    why          varchar(1000) NULL,
    detail       jsonb        NULL,
    via_id       uuid         NULL,
    mcp_grant_id uuid         NULL,
    model        varchar(128) NULL,
    created_at   timestamptz  NOT NULL DEFAULT now(),
    ended_at     timestamptz  NULL,
    ended_why    varchar(24)  NULL,
    judged       varchar(12)  NULL,
    judged_by    uuid         NULL REFERENCES users (id) ON DELETE SET NULL,
    judged_at    timestamptz  NULL,
    CONSTRAINT pk_finding_ai_results PRIMARY KEY (id),
    CONSTRAINT uq_finding_ai_results_id_tenant UNIQUE (id, tenant_id),
    CONSTRAINT fk_finding_ai_results_answers FOREIGN KEY (answers_id, tenant_id) REFERENCES finding_ai_results (id, tenant_id)
        ON DELETE SET NULL (answers_id),
    CONSTRAINT fk_finding_ai_results_finding FOREIGN KEY (finding_id, tenant_id) REFERENCES findings (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT fk_finding_ai_results_run FOREIGN KEY (run_id, tenant_id) REFERENCES ai_runs (id, tenant_id) ON DELETE SET NULL (run_id),
    CONSTRAINT fk_finding_ai_results_via FOREIGN KEY (via_id, tenant_id) REFERENCES via_labels (id, tenant_id),
    CONSTRAINT chk_finding_ai_results_source CHECK (source IN ('comment', 'work', 'platform')),
    CONSTRAINT chk_finding_ai_results_pointer CHECK (
        (source = 'comment' OR comment_id IS NULL)
        AND (source = 'work' OR run_id IS NULL)
        AND ((source = 'work') = (turn IS NOT NULL))
        AND ((source = 'platform') = (triage_id IS NOT NULL))),
    CONSTRAINT chk_finding_ai_results_by CHECK (source = 'platform' OR via_id IS NOT NULL),
    CONSTRAINT chk_finding_ai_results_result CHECK (result IN
        ('real', 'false_positive', 'duplicate', 'needs_person', 'not_enough_data', 'fix_holds', 'fix_fails')),
    CONSTRAINT chk_finding_ai_results_needs CHECK (
        needs <@ ARRAY['repository_access', 'sign_in', 'live_test', 'owner_answer', 'policy_decision', 'newer_scan', 'package_build', 'other']
        AND cardinality(needs) <= 8
        AND (cardinality(needs) > 0 OR result NOT IN ('needs_person', 'not_enough_data'))),
    CONSTRAINT chk_finding_ai_results_known_by CHECK (
        (known_by IS NULL OR known_by IN ('version', 'response', 'code', 'setting', 'test', 'person'))
        AND (known_by IS NOT NULL OR result IN ('duplicate', 'needs_person', 'not_enough_data'))
        AND (known_by IS NULL OR result NOT IN ('needs_person', 'not_enough_data'))),
    CONSTRAINT chk_finding_ai_results_new_evidence CHECK (
        new_evidence IS NULL OR new_evidence IN ('code', 'test', 'package_build', 'vendor_notice', 'person_answer', 'misread')),
    CONSTRAINT chk_finding_ai_results_detail CHECK (
        detail IS NULL OR (jsonb_typeof(detail) = 'object' AND octet_length(detail::text) <= 16384)),
    CONSTRAINT chk_finding_ai_results_ended CHECK (
        (ended_at IS NULL) = (ended_why IS NULL)
        AND (ended_why IS NULL OR ended_why IN ('replaced', 'evidence_changed', 'severity_changed', 'reopened', 'fix_reported',
            'person_wrote', 'rechecked', 'withdrawn', 'not_right', 'agrees', 'earlier_stays'))),
    CONSTRAINT chk_finding_ai_results_judged CHECK (
        (judged IS NULL) = (judged_at IS NULL)
        AND (judged IS NOT NULL OR judged_by IS NULL)
        AND (judged IS NULL OR judged IN ('right', 'not_right')))
);
COMMENT ON TABLE finding_ai_results IS
    'What an AI concluded about a finding: an opinion, never its status. Its texts are untrusted. One row for each conclusion.';
COMMENT ON COLUMN finding_ai_results.source IS
    'comment: a comment with a result; work: work handed in (ai_runs); platform: the built-in AI (ai_triage_results).';
COMMENT ON COLUMN finding_ai_results.turn IS 'The turn of the piece of work. It stays when the run is gone.';
COMMENT ON COLUMN finding_ai_results.needs IS 'What is missing for a decision; required for needs_person and not_enough_data.';
COMMENT ON COLUMN finding_ai_results.known_by IS 'How the AI knows it: by the version alone, or by something stronger.';
COMMENT ON COLUMN finding_ai_results.new_evidence IS 'What it has that the result it answers did not have.';
COMMENT ON COLUMN finding_ai_results.answers_id IS 'The result that was current when this one came.';
COMMENT ON COLUMN finding_ai_results.disputes IS 'This result and what stands contradict each other; a person decides.';
COMMENT ON COLUMN finding_ai_results.why IS 'The reason in the words of the AI. Empty for a comment, which is the reason.';
COMMENT ON COLUMN finding_ai_results.detail IS 'quotes, missing and fix_steps, masked before they are stored.';
COMMENT ON COLUMN finding_ai_results.via_id IS
    'The label of the AI agent or API key that wrote the row (via_labels); null for a person, a scanner or a job.';
COMMENT ON COLUMN finding_ai_results.mcp_grant_id IS
    'The connection it came through. Not a foreign key: it stays when the connection is gone.';
COMMENT ON COLUMN finding_ai_results.model IS 'As the application told it; not checked.';
COMMENT ON COLUMN finding_ai_results.ended_at IS 'When it stopped being about the finding as it is now; NULL: current.';
COMMENT ON COLUMN finding_ai_results.judged IS 'What a person said of it in the console.';

CREATE INDEX idx_finding_ai_results_finding ON finding_ai_results (tenant_id, finding_id, created_at DESC);
-- One current result for each finding, whoever wrote it. It also serves the
-- list's "checked by AI" filter.
CREATE UNIQUE INDEX ux_finding_ai_results_current ON finding_ai_results (tenant_id, finding_id) INCLUDE (result)
    WHERE ended_at IS NULL;
CREATE INDEX idx_finding_ai_results_answers ON finding_ai_results (answers_id) WHERE answers_id IS NOT NULL;
-- One piece of work may answer for several findings. When two of them are
-- merged, both answers are on one finding, and one of them has ended.
CREATE UNIQUE INDEX ux_finding_ai_results_run ON finding_ai_results (run_id, turn, finding_id)
    WHERE run_id IS NOT NULL AND ended_at IS NULL;
CREATE UNIQUE INDEX ux_finding_ai_results_comment ON finding_ai_results (comment_id) WHERE comment_id IS NOT NULL;
CREATE UNIQUE INDEX ux_finding_ai_results_triage ON finding_ai_results (triage_id) WHERE triage_id IS NOT NULL;
CREATE INDEX idx_finding_ai_results_via ON finding_ai_results (via_id) WHERE via_id IS NOT NULL;
CREATE INDEX idx_finding_ai_results_judged_by ON finding_ai_results (judged_by) WHERE judged_by IS NOT NULL;

CREATE POLICY finding_ai_results_tenant_isolation ON finding_ai_results
    USING (((tenant_id = (NULLIF(current_setting('app.current_tenant_id'::text, true), ''::text))::uuid)
        OR (current_setting('app.is_platform_admin'::text, true) = 'true'::text)));

CREATE TRIGGER zz_stamp_via_label BEFORE INSERT ON finding_ai_results FOR EACH ROW
    WHEN (NEW.via_id IS NOT NULL OR COALESCE(current_setting('openctem.via_label', true), '') <> '')
    EXECUTE FUNCTION stamp_via_label();
CREATE TRIGGER zz_refuse_via_change BEFORE UPDATE OF via_id ON finding_ai_results FOR EACH ROW
    WHEN (OLD.via_id IS DISTINCT FROM NEW.via_id) EXECUTE FUNCTION refuse_via_change();

-- A result ends in the transaction of the change that makes it old, whoever
-- makes the change, so a list never works out whether it still holds. One
-- that has ended keeps its reason.
CREATE FUNCTION end_finding_ai_results(p_tenant uuid, p_finding uuid, p_why text) RETURNS void
    LANGUAGE sql
    SET search_path = public, pg_temp
    AS $$
    UPDATE finding_ai_results SET ended_at = now(), ended_why = p_why
     WHERE tenant_id = p_tenant AND finding_id = p_finding AND ended_at IS NULL;
$$;
COMMENT ON FUNCTION end_finding_ai_results(uuid, uuid, text) IS 'Ends the current AI results of a finding with the reason.';

-- Confirming, starting work and closing usually follow from the result, so
-- they do not end it. Reopening and a reported fix ask a new question.
CREATE FUNCTION end_ai_results_of_changed_finding() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
DECLARE
    closed CONSTANT text[] := ARRAY['resolved', 'false_positive', 'accepted', 'duplicate'];
    why text;
BEGIN
    why := CASE
        WHEN OLD.status = ANY (closed) AND NEW.status <> ALL (closed) THEN 'reopened'
        WHEN OLD.status <> 'fix_applied' AND NEW.status = 'fix_applied' THEN 'fix_reported'
        WHEN OLD.severity IS DISTINCT FROM NEW.severity THEN 'severity_changed'
        WHEN OLD.snippet IS DISTINCT FROM NEW.snippet OR OLD.context_snippet IS DISTINCT FROM NEW.context_snippet THEN 'evidence_changed'
    END;
    IF why IS NOT NULL THEN
        PERFORM end_finding_ai_results(NEW.tenant_id, NEW.id, why);
    END IF;
    -- A person who sets the status has decided what the results contradicted
    -- each other about. An application (via_label) and a platform writer
    -- (openctem.transition) are not a person.
    IF OLD.status IS DISTINCT FROM NEW.status
        AND COALESCE(current_setting('openctem.via_label', true), '') = ''
        AND COALESCE(current_setting('openctem.transition', true), '') = '' THEN
        UPDATE finding_ai_results SET disputes = false
         WHERE tenant_id = NEW.tenant_id AND finding_id = NEW.id AND disputes;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER trg_findings_end_ai_results AFTER UPDATE OF status, severity, snippet, context_snippet ON findings FOR EACH ROW
    WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.severity IS DISTINCT FROM NEW.severity
        OR OLD.snippet IS DISTINCT FROM NEW.snippet OR OLD.context_snippet IS DISTINCT FROM NEW.context_snippet)
    EXECUTE FUNCTION end_ai_results_of_changed_finding();

-- A version match is about one version. Another version, another affected
-- range or another check that confirmed it is another question.
CREATE FUNCTION end_ai_results_of_changed_version() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
BEGIN
    PERFORM end_finding_ai_results(NEW.tenant_id, NEW.id, 'evidence_changed');
    RETURN NULL;
END;
$$;
CREATE TRIGGER trg_findings_version_end_ai_results AFTER UPDATE OF metadata ON findings FOR EACH ROW
    WHEN (OLD.metadata->'version_match'->'version' IS DISTINCT FROM NEW.metadata->'version_match'->'version'
        OR OLD.metadata->'version_match'->'range' IS DISTINCT FROM NEW.metadata->'version_match'->'range'
        OR OLD.metadata->'version_match'->'confirmed_by' IS DISTINCT FROM NEW.metadata->'version_match'->'confirmed_by')
    EXECUTE FUNCTION end_ai_results_of_changed_version();

-- Seen again by the same rule is no news, whatever the time or the response
-- body. Another rule or another kind of proof is.
CREATE FUNCTION end_ai_results_of_new_evidence() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM finding_ai_results r WHERE r.tenant_id = NEW.tenant_id AND r.finding_id = NEW.finding_id AND r.ended_at IS NULL)
        AND NOT EXISTS (SELECT 1 FROM finding_evidence e
            WHERE e.tenant_id = NEW.tenant_id AND e.finding_id = NEW.finding_id AND e.id <> NEW.id AND e.origin = 'detection'
              AND e.kind = NEW.kind AND e.rule_id IS NOT DISTINCT FROM NEW.rule_id) THEN
        PERFORM end_finding_ai_results(NEW.tenant_id, NEW.finding_id, 'evidence_changed');
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER trg_finding_evidence_end_ai_results AFTER INSERT ON finding_evidence FOR EACH ROW
    WHEN (NEW.origin = 'detection') EXECUTE FUNCTION end_ai_results_of_new_evidence();

CREATE FUNCTION end_ai_results_of_rechecked_finding() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
BEGIN
    PERFORM end_finding_ai_results(NEW.tenant_id, NEW.finding_id, 'rechecked');
    RETURN NULL;
END;
$$;
CREATE TRIGGER trg_finding_retests_end_ai_results AFTER UPDATE OF status, outcome ON finding_retests FOR EACH ROW
    WHEN (NEW.status = 'completed' AND NEW.outcome IN ('confirmed_fixed', 'not_reproduced', 'still_vulnerable')
        AND (OLD.status <> 'completed' OR OLD.outcome IS DISTINCT FROM NEW.outcome))
    EXECUTE FUNCTION end_ai_results_of_rechecked_finding();

-- A person wrote: the AI did not know that. A comment through an application
-- has a label. openctem.keeps_ai_results is set for the comment that says why
-- somebody judged a result: it must not end what it judges.
CREATE FUNCTION end_ai_results_of_comment() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF COALESCE(current_setting('openctem.keeps_ai_results', true), '') <> 'on' THEN
        PERFORM end_finding_ai_results(NEW.tenant_id, NEW.finding_id, 'person_wrote');
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER trg_finding_comments_end_ai_results AFTER INSERT ON finding_comments FOR EACH ROW
    WHEN (NEW.via_id IS NULL AND NOT NEW.is_status_change) EXECUTE FUNCTION end_ai_results_of_comment();

-- The text that was the reason of a result is another one, or gone.
CREATE FUNCTION end_ai_result_of_changed_comment() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
BEGIN
    UPDATE finding_ai_results
       SET ended_at = now(), ended_why = CASE TG_OP WHEN 'DELETE' THEN 'withdrawn' ELSE 'person_wrote' END
     WHERE comment_id = OLD.id AND ended_at IS NULL;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER trg_finding_comments_edit_ai_result AFTER UPDATE OF content ON finding_comments FOR EACH ROW
    WHEN (OLD.content IS DISTINCT FROM NEW.content) EXECUTE FUNCTION end_ai_result_of_changed_comment();
-- Before, while the result still names the comment.
CREATE TRIGGER trg_finding_comments_delete_ai_result BEFORE DELETE ON finding_comments FOR EACH ROW
    EXECUTE FUNCTION end_ai_result_of_changed_comment();
