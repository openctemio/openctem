DELETE FROM vuln_events WHERE kind IN ('unrejected', 'kev_removed', 'severity_down', 'epss_dropped');
ALTER TABLE vuln_events DROP CONSTRAINT IF EXISTS vuln_events_kind_check;
ALTER TABLE vuln_events ADD CONSTRAINT vuln_events_kind_check CHECK (kind IN ('published', 'ranges_added', 'ranges_widened',
    'severity_up', 'kev_added', 'epss_crossed', 'rejected', 'card_published', 'card_updated', 'card_withdrawn', 'ssvc_raised')) NOT VALID;
