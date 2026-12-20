package audit

// Owner confirmation (docs/architecture/owner-confirmation.md). Changing the
// organization's policy is audited like the other asset settings.
const (
	// ActionTenantOwnerConfirmationUpdated: the organization turned the
	// periodic owner confirmation on or off or changed its interval.
	ActionTenantOwnerConfirmationUpdated Action = "tenant.owner_confirmation_updated"
)

var _ = registerActions("tenant", map[Action]Severity{
	ActionTenantOwnerConfirmationUpdated: SeverityMedium,
})
