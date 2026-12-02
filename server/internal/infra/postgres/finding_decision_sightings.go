package postgres

// Re-seen after a decision (server/docs/architecture/deduplication.md, "Seen
// again after a decision", migration finding_decision_seen_counter).

// decidedStatusesSQL are the statuses a person decided (the statuses the
// counter follows; the reset trigger names the same three).
const decidedStatusesSQL = `('false_positive', 'accepted', 'duplicate')`

// decisionSightingSetSQL is the SET part a sighting statement adds next to
// occurrence_count: a sighting of a decided finding counts one and moves its
// last time; any other sighting leaves both alone. alias names the row being
// updated (its stored status decides, never the incoming one).
func decisionSightingSetSQL(alias string) string {
	decided := alias + ".status IN " + decidedStatusesSQL
	return `
			decision_seen_count = ` + alias + `.decision_seen_count + CASE WHEN ` + decided + ` THEN 1 ELSE 0 END,
			decision_last_seen_at = CASE WHEN ` + decided + ` THEN NOW() ELSE ` + alias + `.decision_last_seen_at END`
}
