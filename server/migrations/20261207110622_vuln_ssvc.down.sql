-- vuln_ssvc (down)
DELETE FROM vuln_events WHERE kind = 'ssvc_raised';
ALTER TABLE vuln_events DROP CONSTRAINT IF EXISTS vuln_events_kind_check;
ALTER TABLE vuln_events ADD CONSTRAINT vuln_events_kind_check CHECK (kind IN ('published', 'ranges_added', 'ranges_widened',
    'severity_up', 'kev_added', 'epss_crossed', 'rejected', 'card_published', 'card_updated', 'card_withdrawn')) NOT VALID;

DELETE FROM vuln_event_cursors WHERE name = 'ssvc';
ALTER TABLE vuln_event_cursors DROP CONSTRAINT IF EXISTS vuln_event_cursors_name_check;
ALTER TABLE vuln_event_cursors ADD CONSTRAINT vuln_event_cursors_name_check
    CHECK (name IN ('corpus', 'kev', 'epss', 'planner'));

ALTER TABLE vuln_event_state DROP COLUMN IF EXISTS ssvc_rank;
DROP TABLE IF EXISTS vuln_ssvc_state;
DROP TABLE IF EXISTS vuln_ssvc;
