package audit

// Owner confirmation (docs/architecture/owner-confirmation.md). Changing the
// organization's policy is audited like the other asset settings.
const (
	// ActionTenantOwnerConfirmationUpdated: the organization turned the
	// periodic owner confirmation on or off or changed its interval.
	ActionTenantOwnerConfirmationUpdated Action = "tenant.owner_confirmation_updated"
	// ActionAssetOwnerConfirmed: an owner (or an administrator for them)
	// confirmed an asset is theirs.
	ActionAssetOwnerConfirmed Action = "asset.owner_confirmed"
	// ActionAssetOwnerDisputed: a person said an asset is not theirs. The
	// owners are not changed; an administrator decides.
	ActionAssetOwnerDisputed Action = "asset.owner_disputed"
)

var _ = registerActions("tenant", map[Action]Severity{
	ActionTenantOwnerConfirmationUpdated: SeverityMedium,
})

var _ = registerActions("asset", map[Action]Severity{
	ActionAssetOwnerConfirmed: SeverityLow,
	ActionAssetOwnerDisputed:  SeverityMedium,
})
