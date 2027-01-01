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
	calls := map[string]map[string]any{"list_tasks": {}, "get_task": {"task_id": task}}
	for name, args := range calls {
		if out := r.tool(name, args, read, permission.FindingsRead.String()); !strings.Contains(out, "src/auth/token.ts") || !strings.Contains(out, `\"line\":42`) {
			t.Errorf("%s with findings:read has no place: %.1200s", name, out)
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
