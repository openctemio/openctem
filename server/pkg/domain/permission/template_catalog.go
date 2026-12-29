package permission

// Which role templates are offered, in which order, and what replaces the ones
// that are not (docs/specs/role-templates.md).

// TemplateGroup says where a template is offered.
type TemplateGroup string

const (
	// TemplateFirst templates are shown at once.
	TemplateFirst TemplateGroup = "first"
	// TemplateMore templates are shown behind a link.
	TemplateMore TemplateGroup = "more"
	// TemplateAddon templates are offered as an addition to another one.
	TemplateAddon TemplateGroup = "addon"
	// TemplateRetired templates start nothing new. They stay in the catalog,
	// because roles and teams made from them keep their id.
	TemplateRetired TemplateGroup = "retired"
)

// Offered reports whether the template may be chosen for something new.
func (t RoleTemplate) Offered() bool { return true }

// ReplacementName is the display name of what replaces a retired template, or
// "" when nothing does.
func ReplacementName(RoleTemplate) string { return "" }
