package routes

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

const exclusionsPath = "/api/v1/scope/exclusions"

// The question about critical findings counts only assets the member sees.
func TestScopeExclusionCriticalCount_WithinDataScope_DB(t *testing.T) {
	w, _ := newApprovalWorld(t)
	critical := func(asset string) {
		w.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT $1::uuid, tenant_id, id, 'manual', 'test', 'finding', 'critical', ($1::uuid)::text, 'new' FROM assets WHERE tenant_id = $2 AND name = $3`,
			uuid.NewString(), w.org, asset)
	}
	critical("hidden.reach.example")
	const code = "EXCLUSION_CLOSES_CRITICAL_FINDINGS"
	add := func(u policyUser, pattern string) (single, bulk string) {
		defer w.clear()
		_, bulk = w.do(u, http.MethodPost, exclusionsPath+"/bulk", fmt.Sprintf(`{"items":[{"exclusion_type":"domain","pattern":%q}],"kind":"retired"}`, pattern))
		w.clear()
		_, single = w.do(u, http.MethodPost, exclusionsPath, fmt.Sprintf(`{"exclusion_type":"domain","pattern":%q,"kind":"retired","reason":"gone"}`, pattern))
		return single, bulk
	}
	for _, pattern := range []string{"hidden.reach.example", "absent.reach.example", "*.reach.example"} {
		if single, bulk := add(w.limited, pattern); strings.Contains(single+bulk, code) {
			t.Errorf("%s: the answer counts findings the member does not see: %s %s", pattern, single, bulk)
		}
	}
	if single, bulk := add(w.full, "hidden.reach.example"); !strings.Contains(single, code) || !strings.Contains(bulk, code) {
		t.Errorf("full access is not asked: %s %s", single, bulk)
	}
	critical("seen.reach.example")
	if single, bulk := add(w.limited, "seen.reach.example"); !strings.Contains(single, code) || !strings.Contains(bulk, code) {
		t.Errorf("a member is not asked about findings they see: %s %s", single, bulk)
	}
}
