package audit

// ActionTenantWorkEmailUpdated: the organization turned e-mail about people's
// own work on or off (docs/specs/personal-email.md).
const ActionTenantWorkEmailUpdated Action = "tenant.work_email_updated"

var _ = registerActions("tenant", map[Action]Severity{
	ActionTenantWorkEmailUpdated: SeverityMedium,
})
