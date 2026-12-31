-- A deadline that moves to a later date which has not passed (a severity or
-- priority class lowered, a longer acceptance) is a new promise: the breach and
-- at-risk marks of the old date are cleared, so the new date is announced once
-- when it comes. The clock start (sla_started_at) is unchanged.
--
-- Live impact: CREATE OR REPLACE of one trigger function; no table is locked
-- or rewritten. Rows whose deadline already moved keep their marks until the
-- deadline moves again or a new clock starts.

CREATE OR REPLACE FUNCTION track_finding_sla_episode() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.sla_deadline IS NOT NULL AND NEW.sla_started_at IS NULL THEN
            NEW.sla_started_at := finding_sla_first_start(NEW.source, NEW.first_detected_at, NEW.created_at);
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.sla_started_at IS NOT DISTINCT FROM OLD.sla_started_at AND NEW.sla_deadline IS NOT NULL THEN
        IF OLD.sla_deadline IS NULL THEN
            NEW.sla_started_at := finding_sla_first_start(NEW.source, NEW.first_detected_at, NEW.created_at);
        ELSIF OLD.branch_only AND NOT NEW.branch_only THEN
            NEW.sla_started_at := NOW();
        END IF;
    END IF;

    IF NEW.sla_started_at IS DISTINCT FROM OLD.sla_started_at
       OR (NOT is_open_finding_status(OLD.status) AND is_open_finding_status(NEW.status))
       OR (NEW.sla_deadline > OLD.sla_deadline AND NEW.sla_deadline > NOW()) THEN
        NEW.sla_breach_notified_at := NULL;
        NEW.sla_at_risk_notified_at := NULL;
    END IF;
    RETURN NEW;
END;
$$;

COMMENT ON FUNCTION track_finding_sla_episode() IS
    'Row trigger: fills findings.sla_started_at for a first deadline or a branch promotion, and clears the SLA notified-at columns when a new clock starts, a closed finding reopens or the deadline moves to a later date that has not passed';
