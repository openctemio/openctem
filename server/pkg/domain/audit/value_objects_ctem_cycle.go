package audit

// Writes to a CTEM cycle. Closing past a failed coverage check has its own
// action in value_objects.go.
const (
	ActionCTEMCycleCreated           Action = "ctem_cycle.created"
	ActionCTEMCycleUpdated           Action = "ctem_cycle.updated"
	ActionCTEMCycleActivated         Action = "ctem_cycle.activated"
	ActionCTEMCycleReviewStarted     Action = "ctem_cycle.review_started"
	ActionCTEMCycleClosed            Action = "ctem_cycle.closed"
	ActionCTEMCycleScopeNotesUpdated Action = "ctem_cycle.scope_notes_updated"
	ActionCTEMCycleProfilesLinked    Action = "ctem_cycle.profiles_linked"
	ActionCTEMCycleProfileUnlinked   Action = "ctem_cycle.profile_unlinked"
)

var _ = registerActions("ctem_cycle", map[Action]Severity{
	ActionCTEMCycleCreated:           SeverityMedium,
	ActionCTEMCycleUpdated:           SeverityMedium,
	ActionCTEMCycleActivated:         SeverityMedium,
	ActionCTEMCycleReviewStarted:     SeverityLow,
	ActionCTEMCycleClosed:            SeverityMedium,
	ActionCTEMCycleScopeNotesUpdated: SeverityLow,
	ActionCTEMCycleProfilesLinked:    SeverityLow,
	ActionCTEMCycleProfileUnlinked:   SeverityLow,
})
