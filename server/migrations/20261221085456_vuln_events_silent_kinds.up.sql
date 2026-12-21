-- Vulnerability events that lower urgency (docs/rfcs/RFC-117-emerging-threat-alerts.md,
-- "Silent events"): kev_removed, severity_down and epss_dropped re-plan the
-- alerts of the vulnerability but never open an alert or send a message;
-- unrejected re-plans the alerts of a rejected record published again.
--
-- Live impact: the kind check is replaced NOT VALID (catalog change under a
-- brief lock, no scan); it is validated in its own migration
-- (vuln_events_silent_kinds_validate). No data changes.

ALTER TABLE vuln_events DROP CONSTRAINT IF EXISTS vuln_events_kind_check;
ALTER TABLE vuln_events ADD CONSTRAINT vuln_events_kind_check CHECK (kind IN ('published', 'ranges_added', 'ranges_widened',
    'severity_up', 'kev_added', 'epss_crossed', 'rejected', 'card_published', 'card_updated', 'card_withdrawn', 'ssvc_raised',
    'unrejected', 'kev_removed', 'severity_down', 'epss_dropped')) NOT VALID;
