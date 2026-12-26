package audit

// Control tests decide what counts as an open risk, so their results are
// recorded.

const (
	// ActionControlTestResultRecorded: the result of a control test, with the
	// status before and after (never the evidence).
	ActionControlTestResultRecorded Action = "control_test.result_recorded"
)

// ResourceTypeControlTest is a test of a security control.
const ResourceTypeControlTest ResourceType = "control_test"

var (
	_ = registerActions("control_test", map[Action]Severity{
		ActionControlTestResultRecorded: SeverityMedium,
	})
)

func init() {
	configResourceTypes[ResourceTypeControlTest] = struct{}{}
}
