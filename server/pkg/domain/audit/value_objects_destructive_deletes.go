package audit

// Destructive deletes of tenant configuration and inventory objects. Each
// delete leaves one entry per deleted object (a bulk delete leaves one per
// item that was deleted), so an administrator can answer who removed an
// object and when after the row is gone.
const (
	ActionAssetGroupDeleted        Action = "asset_group.deleted"
	ActionBusinessUnitDeleted      Action = "business_unit.deleted"
	ActionBusinessServiceDeleted   Action = "business_service.deleted"
	ActionAttackerProfileDeleted   Action = "attacker_profile.deleted"
	ActionPentestTemplateDeleted   Action = "pentest_template.deleted"
	ActionAssetRelationshipDeleted Action = "asset_relationship.deleted"
	ActionAssetDuplicateMerged     Action = "asset.duplicate_merged"
)

// Resource types.
const (
	ResourceTypeBusinessUnit      ResourceType = "business_unit"
	ResourceTypeBusinessService   ResourceType = "business_service"
	ResourceTypeAttackerProfile   ResourceType = "attacker_profile"
	ResourceTypePentestTemplate   ResourceType = "pentest_template"
	ResourceTypeAssetRelationship ResourceType = "asset_relationship"
)

// Asset groups decide what a scan of the group covers and, through scope
// rules, what a team sees: creating and changing one is recorded too.
const (
	ActionAssetGroupCreated Action = "asset_group.created"
	ActionAssetGroupUpdated Action = "asset_group.updated"
)

var _ = registerActions("asset_group", map[Action]Severity{
	ActionAssetGroupCreated: SeverityLow,
	ActionAssetGroupUpdated: SeverityMedium,
	ActionAssetGroupDeleted: SeverityMedium,
})

// Business units and services feed the effective criticality of their
// assets, and so the priority of their findings: every create, edit and
// asset link or unlink is recorded with the values before and after. An edit
// that lowers criticality is recorded at High severity with its reason.
const (
	ActionBusinessUnitCreated          Action = "business_unit.created"
	ActionBusinessUnitUpdated          Action = "business_unit.updated"
	ActionBusinessUnitAssetAdded       Action = "business_unit.asset_added"
	ActionBusinessUnitAssetRemoved     Action = "business_unit.asset_removed"
	ActionBusinessServiceCreated       Action = "business_service.created"
	ActionBusinessServiceUpdated       Action = "business_service.updated"
	ActionBusinessServiceAssetLinked   Action = "business_service.asset_linked"
	ActionBusinessServiceAssetUnlinked Action = "business_service.asset_unlinked"
)

var _ = registerActions("business_unit", map[Action]Severity{
	ActionBusinessUnitDeleted:      SeverityMedium,
	ActionBusinessUnitCreated:      SeverityLow,
	ActionBusinessUnitUpdated:      SeverityMedium,
	ActionBusinessUnitAssetAdded:   SeverityLow,
	ActionBusinessUnitAssetRemoved: SeverityMedium,
})

var _ = registerActions("business_service", map[Action]Severity{
	ActionBusinessServiceDeleted:       SeverityMedium,
	ActionBusinessServiceCreated:       SeverityLow,
	ActionBusinessServiceUpdated:       SeverityMedium,
	ActionBusinessServiceAssetLinked:   SeverityLow,
	ActionBusinessServiceAssetUnlinked: SeverityMedium,
})

var _ = registerActions("attacker_profile", map[Action]Severity{
	ActionAttackerProfileDeleted: SeverityMedium,
})

var _ = registerActions("pentest_template", map[Action]Severity{
	ActionPentestTemplateDeleted: SeverityMedium,
})

// Relationship writes change the edges attack paths and exposure chains are
// computed from, so every create, edit and approved suggestion is recorded
// like a delete: who changed which edge, and when.
const (
	ActionAssetRelationshipCreated Action = "asset_relationship.created"
	ActionAssetRelationshipUpdated Action = "asset_relationship.updated"
	// ActionAssetRelationshipApproved records approved relationship
	// suggestions (one entry per approval request; a bulk approval carries
	// the number of relationships it created).
	ActionAssetRelationshipApproved Action = "asset_relationship.approved"
	// Decisions on suggestions that make no edge: they still decide which
	// edges there will be.
	ActionAssetRelationshipSuggestionDismissed  Action = "asset_relationship.suggestion_dismissed"
	ActionAssetRelationshipSuggestionUpdated    Action = "asset_relationship.suggestion_updated"
	ActionAssetRelationshipSuggestionsGenerated Action = "asset_relationship.suggestions_generated"
)

var _ = registerActions("asset_relationship", map[Action]Severity{
	ActionAssetRelationshipDeleted:  SeverityLow,
	ActionAssetRelationshipCreated:  SeverityLow,
	ActionAssetRelationshipUpdated:  SeverityLow,
	ActionAssetRelationshipApproved: SeverityLow,

	ActionAssetRelationshipSuggestionDismissed:  SeverityLow,
	ActionAssetRelationshipSuggestionUpdated:    SeverityLow,
	ActionAssetRelationshipSuggestionsGenerated: SeverityLow,
})

// ActionAssetDuplicateMerged is recorded once per asset a duplicate
// review approval folds into the kept asset and deletes. High, like any
// asset deletion: the asset's rows move to the kept asset and the asset
// itself is gone.
var _ = registerActions("asset", map[Action]Severity{
	ActionAssetDuplicateMerged: SeverityHigh,
})

func init() {
	for _, r := range []ResourceType{
		ResourceTypeAssetGroup, ResourceTypeBusinessUnit, ResourceTypeBusinessService,
		ResourceTypeAttackerProfile, ResourceTypePentestTemplate, ResourceTypeAssetRelationship,
	} {
		configResourceTypes[r] = struct{}{}
	}
}
