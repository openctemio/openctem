-- Holds waiting for a status are kept as below-threshold holds with the
-- waited-for status in their detail, so no hold is lost when going down.
UPDATE ticket_create_holds
SET reason = 'below_threshold', detail = 'waiting_status:' || detail
WHERE reason = 'waiting_status';

ALTER TABLE ticket_create_holds DROP CONSTRAINT IF EXISTS chk_ticket_create_holds_reason;
ALTER TABLE ticket_create_holds
    ADD CONSTRAINT chk_ticket_create_holds_reason
    CHECK (reason IN ('below_threshold', 'daily_cap', 'create_failed'));

ALTER TABLE ticket_create_policies DROP CONSTRAINT IF EXISTS chk_ticket_create_policies_from_status;
ALTER TABLE ticket_create_policies DROP COLUMN IF EXISTS create_from_status;
