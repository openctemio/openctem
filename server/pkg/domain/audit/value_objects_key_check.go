package audit

const (
	// ActionTenantKeyCheckChanged records turning on or off the checking of
	// whether keys found in source code still work. Both are critical: on, a
	// scan uses keys that are not the organization's to use without its
	// decision; off, a protection stops.
	ActionTenantKeyCheckChanged Action = "tenant.leaked_key_check_changed"
)

var _ = registerActions("key_check", map[Action]Severity{
	ActionTenantKeyCheckChanged: SeverityCritical,
})
