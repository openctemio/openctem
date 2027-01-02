package audit

// Compliance (server/internal/app/compliance). An assessment is the
// organization's own statement that a control is met, and a mapping says which
// findings bear on a control, so every change is recorded with what it was
// before.

const (
	ActionComplianceAssessmentUpdated Action = "compliance.assessment_updated"
	ActionComplianceFindingMapped     Action = "compliance.finding_mapped"
	ActionComplianceFindingUnmapped   Action = "compliance.finding_unmapped"
)

const (
	// ResourceTypeComplianceAssessment is the assessment of one control.
	ResourceTypeComplianceAssessment ResourceType = "compliance_assessment"
	// ResourceTypeComplianceMapping is one finding-to-control mapping.
	ResourceTypeComplianceMapping ResourceType = "compliance_mapping"
)

var _ = registerActions("compliance", map[Action]Severity{
	ActionComplianceAssessmentUpdated: SeverityMedium,
	ActionComplianceFindingMapped:     SeverityLow,
	ActionComplianceFindingUnmapped:   SeverityMedium,
})

func init() {
	configResourceTypes[ResourceTypeComplianceAssessment] = struct{}{}
	configResourceTypes[ResourceTypeComplianceMapping] = struct{}{}
}
