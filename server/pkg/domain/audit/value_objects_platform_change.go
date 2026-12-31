package audit

// ActionPlatformSettingChanged: a platform administrator changed a setting of
// the organization (docs/specs/platform-changes-in-organization-log.md). The
// entry says "platform administrator" and never who.
const ActionPlatformSettingChanged Action = "platform.setting_changed"

var _ = registerActions("platform", map[Action]Severity{
	ActionPlatformSettingChanged: SeverityHigh,
})
