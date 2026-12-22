-- Ticket create policy: the finding status from which the automatic path
-- files the issue (docs/architecture/ticket-create-policy.md), and the hold
-- reason of a finding that waits for that status.
--
-- Live impact: schema only, no data is rewritten. The new column has a
-- constant default ('new' = create as soon as found, today's behaviour), so
-- PostgreSQL adds it without rewriting the table and every stored policy
-- keeps working as before. The hold reason check is swapped: added NOT VALID
-- and then validated, so the small holds table is not locked for writes
-- while it is checked.
--
-- lock-ok(constraint): ticket_create_policies holds one row per integration (a few per organization); checking the new check under the lock is instant.
-- lock-ok(validate): ticket_create_holds holds only the findings waiting on a policy gate (a few thousand rows at most, purged on release); the add and the validate in one transaction hold the lock for milliseconds.

ALTER TABLE ticket_create_policies
    ADD COLUMN IF NOT EXISTS create_from_status varchar(16) NOT NULL DEFAULT 'new';

ALTER TABLE ticket_create_policies
    DROP CONSTRAINT IF EXISTS chk_ticket_create_policies_from_status;
ALTER TABLE ticket_create_policies
    ADD CONSTRAINT chk_ticket_create_policies_from_status
    CHECK (create_from_status IN ('new', 'confirmed', 'in_progress'));

COMMENT ON COLUMN ticket_create_policies.create_from_status IS
    'First finding status at which the automatic path files the issue: new (as soon as found), confirmed or in_progress.';

ALTER TABLE ticket_create_holds DROP CONSTRAINT IF EXISTS chk_ticket_create_holds_reason;
ALTER TABLE ticket_create_holds
    ADD CONSTRAINT chk_ticket_create_holds_reason
    CHECK (reason IN ('below_threshold', 'daily_cap', 'create_failed', 'waiting_status')) NOT VALID;
ALTER TABLE ticket_create_holds VALIDATE CONSTRAINT chk_ticket_create_holds_reason;
