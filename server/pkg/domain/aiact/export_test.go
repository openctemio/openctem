package aiact

// The tables, for the tests that also need the permission catalog. That
// package imports this one through the organization's settings.
var (
	PermissionsOf = permissionsOf
	Rules         = rules
)

func (r rule) Reads() bool { return r.reads }
