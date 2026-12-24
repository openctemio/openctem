package audit

// Exceptions (suppression rules) and control tests decide what counts as an
// open risk, so who asked for one and who decided alone is recorded.

const (
	// ActionSuppressionRuleCreated: somebody requested a rule.
	ActionSuppressionRuleCreated Action = "suppression_rule.created"
	// ActionSuppressionRuleApprovedAlone: the organization's approval levels
	// let the requester put the rule in force without another person.
	ActionSuppressionRuleApprovedAlone Action = "suppression_rule.approved_alone"
	// ActionControlTestResultRecorded: the result of a control test, with the
	// status before and after (never the evidence).
	ActionControlTestResultRecorded Action = "control_test.result_recorded"
)

// ResourceTypeControlTest is a test of a security control.
const ResourceTypeControlTest ResourceType = "control_test"

var (
	_ = registerActions("suppression", map[Action]Severity{
		ActionSuppressionRuleCreated:       SeverityMedium,
		ActionSuppressionRuleApprovedAlone: SeverityHigh,
	})
	_ = registerActions("control_test", map[Action]Severity{
		ActionControlTestResultRecorded: SeverityMedium,
	})
)

func init() {
	configResourceTypes[ResourceTypeControlTest] = struct{}{}
}
