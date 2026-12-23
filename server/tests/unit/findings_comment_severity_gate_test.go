package unit

import (
	"reflect"
	"testing"
)

// findings:write used to gate re-scoring a finding along with every other
// change, so whoever could comment or record remediation steps could also
// lower a finding's severity. Severity and classification now need
// findings:severity, comments and reactions findings:comment (migration
// 001534 grants both to every role that held findings:write).
func TestFindingSeverityAndCommentGates(t *testing.T) {
	m := buildRoutePermissionMap(t)
	want := map[string][]string{
		"PATCH /api/v1/findings/{id}/severity":                   {"findings:severity"},
		"PATCH /api/v1/findings/{id}/classify":                   {"findings:severity"},
		"POST /api/v1/findings/{id}/comments":                    {"findings:comment"},
		"PUT /api/v1/findings/{id}/comments/{comment_id}":        {"findings:comment"},
		"DELETE /api/v1/findings/{id}/comments/{comment_id}":     {"findings:comment"},
		"POST /api/v1/comments/{comment_id}/reactions":           {"findings:comment"},
		"DELETE /api/v1/comments/{comment_id}/reactions/{emoji}": {"findings:comment"},
		"POST /api/v1/findings/{id}/remediation/steps":           {"findings:write"},
		"POST /api/v1/findings/actions/fix-applied":              {"findings:fix_apply"},
	}
	for route, perms := range want {
		got, ok := m[route]
		if !ok {
			t.Errorf("%s not parsed", route)
			continue
		}
		if !reflect.DeepEqual(got.Permissions, perms) {
			t.Errorf("%s: gate %v, want %v", route, got.Permissions, perms)
		}
	}
	// Starting and claiming one's own fix needs only findings:fix_apply; the
	// transition engine refuses it every other move.
	status := m["PATCH /api/v1/findings/{id}/status"]
	if want := [][]string{{"findings:fix_apply", "findings:status"}}; len(status.Permissions) != 0 || !reflect.DeepEqual(status.AnyOf, want) {
		t.Errorf("status route gate = %+v, want any of %v", status, want)
	}
}
