package dashboardfact

import "errors"

// ErrOrganizationDeleting: the tenant's facts are left alone because the
// tenant is being deleted. Not a failure: if the deletion does not go through,
// the work resumes.
var ErrOrganizationDeleting = errors.New("the organization is being deleted")
