package permission

import "github.com/openctemio/openctem/server/pkg/domain/aiperm"

// coveredBy names, for a narrow permission, the wider one whose holder can
// already do everything the narrow one allows.
var coveredBy = map[Permission]Permission{ //nolint:gochecknoglobals // fixed table
	CIRunsRead: CIRead,
}

// Covers reports whether somebody may hand out p: they hold it, or they hold
// the wider permission that includes it. The built-in roles carry only the
// wider one, so without this an administrator could not give the narrow one.
// It is for giving rights; a route names every permission it accepts.
func Covers(holds func(string) bool, p string) bool {
	p = aiperm.Canonical(p)
	if holds(p) {
		return true
	}
	wider, ok := coveredBy[Permission(p)]
	return ok && holds(wider.String())
}
