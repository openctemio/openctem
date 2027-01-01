-- sensor.offline and sla_warning became default events. A channel gets them
-- only when its event list is still one the product wrote itself: a list a
-- person changed is kept as it is.
-- lock-ok(dml): one row per notification channel an organization set up (a few each, tens of thousands in all with many thousands of organizations); only channels still on a shipped list are row-locked.
WITH defaults(types) AS (
    VALUES
        ('["security_alert", "new_finding", "new_exposure", "sla_breach", "finding_assigned", "workflow_notification", "approval_requested", "finding_priority_escalated"]'::jsonb),
        ('["new_finding", "new_exposure", "sla_breach", "finding_assigned", "workflow_notification", "approval_requested", "finding_priority_escalated"]'),
        ('["new_finding", "new_exposure", "sla_breach", "finding_assigned", "workflow_notification", "approval_requested", "finding_priority_escalated", "ci.schedule_missed", "ci.coverage_regression", "ci.runner_outdated"]'),
        ('["new_finding", "new_exposure", "sla_breach", "finding_assigned", "workflow_notification", "approval_requested", "finding_priority_escalated", "ci.schedule_missed", "ci.coverage_regression", "ci.runner_outdated", "ci.break_glass", "ci.token_refusals"]'),
        ('["new_finding", "new_exposure", "sla_breach", "finding_assigned", "workflow_notification", "approval_requested", "finding_priority_escalated", "ci.schedule_missed", "ci.coverage_regression", "ci.runner_outdated", "ci.break_glass", "ci.token_refusals", "ci.ungated_merge"]'),
        ('["new_finding", "new_exposure", "attack_surface_digest", "sla_breach", "finding_assigned", "workflow_notification", "approval_requested", "finding_priority_escalated", "ci.schedule_missed", "ci.coverage_regression", "ci.runner_outdated", "ci.break_glass", "ci.token_refusals"]'),
        ('["new_finding", "new_exposure", "attack_surface_digest", "coverage_gap", "sla_breach", "finding_assigned", "workflow_notification", "approval_requested", "finding_priority_escalated", "ci.schedule_missed", "ci.coverage_regression", "ci.runner_outdated", "ci.break_glass", "ci.token_refusals", "ci.ungated_merge"]'),
        ('["new_finding", "new_exposure", "attack_surface_digest", "coverage_gap", "sla_breach", "finding_assigned", "workflow_notification", "approval_requested", "finding_priority_escalated", "scoring_change_applied", "ci.schedule_missed", "ci.coverage_regression", "ci.runner_outdated", "ci.break_glass", "ci.token_refusals", "ci.ungated_merge"]'),
        ('["new_finding", "new_exposure", "attack_surface_digest", "coverage_gap", "sla_breach", "finding_assigned", "workflow_notification", "approval_requested", "finding_priority_escalated", "scoring_change_applied", "emerging_threat", "emerging_threat_digest", "ci.schedule_missed", "ci.coverage_regression", "ci.runner_outdated", "ci.break_glass", "ci.token_refusals", "ci.ungated_merge"]'),
        ('["new_finding", "new_exposure", "attack_surface_digest", "coverage_gap", "sla_breach", "finding_assigned", "workflow_notification", "approval_requested", "finding_priority_escalated", "scoring_change_applied", "emerging_threat", "emerging_threat_digest", "ci.schedule_missed", "ci.coverage_regression", "ci.runner_outdated", "scan.schedule_missed", "ci.break_glass", "ci.token_refusals", "ci.ungated_merge"]'),
        ('["new_finding", "new_exposure", "attack_surface_digest", "coverage_gap", "finding_held_critical", "sla_breach", "finding_assigned", "workflow_notification", "approval_requested", "finding_priority_escalated", "scoring_change_applied", "emerging_threat", "emerging_threat_digest", "ci.schedule_missed", "ci.coverage_regression", "ci.runner_outdated", "scan.schedule_missed", "ci.break_glass", "ci.token_refusals", "ci.ungated_merge"]'),
        ('["new_finding", "new_exposure", "attack_surface_digest", "coverage_gap", "finding_held_critical", "sla_breach", "finding_assigned", "workflow_notification", "approval_requested", "finding_priority_escalated", "scoring_change_applied", "emerging_threat", "emerging_threat_digest", "ci.schedule_missed", "ci.coverage_regression", "ci.runner_outdated", "scan.schedule_missed", "ci.break_glass", "ci.token_refusals", "ci.ungated_merge", "ci.new_repository_group"]'),
        ('["new_finding", "new_exposure", "attack_surface_digest", "coverage_gap", "finding_held_critical", "sla_breach", "finding_assigned", "workflow_notification", "approval_requested", "finding_priority_escalated", "scoring_change_applied", "emerging_threat", "emerging_threat_digest", "ci.schedule_missed", "ci.coverage_regression", "ci.runner_outdated", "scan.schedule_missed", "ci.break_glass", "ci.gate_reopened", "ci.token_refusals", "ci.ungated_merge", "ci.new_repository_group"]'),
        ('["security_alert", "new_finding", "new_exposure"]'),
        ('["security_alert", "new_finding", "new_exposure", "finding_priority_escalated"]')
),
-- A default list, as shipped or with the events earlier upgrades added to
-- existing channels.
shipped(types) AS (
    SELECT types FROM defaults
    UNION
    SELECT (SELECT jsonb_agg(DISTINCT e) FROM jsonb_array_elements(
        d.types || '["attack_surface_digest", "scoring_change_applied", "emerging_threat", "emerging_threat_digest"]'::jsonb) e)
    FROM defaults d
)
UPDATE integration_notification_extensions n
   SET enabled_event_types = n.enabled_event_types || '["sensor.offline", "sla_warning"]'::jsonb
 WHERE EXISTS (SELECT 1 FROM shipped s
                WHERE n.enabled_event_types @> s.types AND s.types @> n.enabled_event_types);
