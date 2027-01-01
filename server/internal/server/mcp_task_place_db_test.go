package server

// A task row says which file, only to a connection that may read findings.

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

func TestMCP_TaskPlaceNeedsFindingsRead(t *testing.T) {
	r := newMCPRequestRig(t)
	r.exec(`UPDATE findings SET file_path = 'src/auth/token.ts', start_line = 42 WHERE id = $1`, r.findingIn)
	task := r.seedTaskFor(r.findingIn, r.member.String(), "rotate the key")
	read := permission.RemediationRead.String()
	// The sample-key mark is set by whoever writes the scanned file: people
	// see it, the AI does not.
	r.exec(`UPDATE findings SET metadata = COALESCE(metadata, '{}'::jsonb) || '{"_secret_facts":{"placeholder":true}}'::jsonb WHERE id = $1`, r.findingIn)
	calls := map[string]map[string]any{"list_tasks": {}, "get_task": {"task_id": task}}
	for name, args := range calls {
		if out := r.tool(name, args, read, permission.FindingsRead.String()); !strings.Contains(out, "src/auth/token.ts") || !strings.Contains(out, `\"line\":42`) {
			t.Errorf("%s with findings:read has no place: %.1200s", name, out)
		}
		if out := r.tool(name, args, read, permission.FindingsRead.String()); strings.Contains(out, "sample_key") {
			t.Errorf("%s gives the sample-key mark to the AI: %.1200s", name, out)
		}
		out := r.tool(name, args, read)
		if !strings.Contains(out, task) {
			t.Errorf("%s without findings:read lost the task: %.1200s", name, out)
		}
		if strings.Contains(out, "token.ts") || strings.Contains(out, `\"place\"`) {
			t.Errorf("%s shows a place without findings:read: %.1200s", name, out)
		}
	}
}
