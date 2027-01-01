package audit

// The second person settings (server/docs/specs/second-person-settings.md):
// one row for each matter turned on, turned off or kept on. The matters
// stored in an older setting keep that setting's own action.
const ActionSecondPersonChanged Action = "second_person.settings_changed"

var _ = registerActions("second_person", map[Action]Severity{
	ActionSecondPersonChanged: SeverityHigh,
})
