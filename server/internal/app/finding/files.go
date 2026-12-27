package finding

import "context"

// AuthorizeFindingFiles is not implemented yet.
func (s *VulnerabilityService) AuthorizeFindingFiles(_ context.Context, _, _, _ string, _ bool) (bool, error) {
	return false, nil
}
