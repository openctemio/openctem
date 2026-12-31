package server

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// namedPeople is a finding that names people with names no other text holds.
type namedPeople struct {
	r           *mcpPermRig
	p           mcpPerson
	other       shared.ID
	finding     string
	get, list   func() string
	neverToSend []string
}

func newNamedPeople(t *testing.T) *namedPeople {
	t.Helper()
	r := newMCPRequestRig(t)
	f := &namedPeople{r: r, finding: r.findingIn}
	f.p = r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	f.other = r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead).id
	r.exec(`UPDATE users SET name = 'Zelda Quorum' WHERE id = $1`, f.other.String())
	r.exec(`UPDATE users SET name = 'Myrtle Oneself' WHERE id = $1`, f.p.id.String())
	r.exec(`UPDATE findings SET source = 'dast' WHERE id = $1`, f.finding)
	r.allowDetails(r.tenantA, f.p)
	f.get = func() string {
		_, body := r.appCall(f.p, "get_finding", map[string]any{"finding_id": f.finding, "include": []string{"comments", "history"}})
		return toolText(t, body)
	}
	f.list = func() string {
		_, body := r.appCall(f.p, "list_findings", map[string]any{})
		return toolText(t, body)
	}
	f.neverToSend = []string{"Zelda", "Quorum", "Myrtle", "Oneself", f.other.String(), f.p.id.String()}
	return f
}

// say checks that both reads of the finding say every one of wants and name
// nobody.
func (f *namedPeople) say(wants ...string) {
	f.r.t.Helper()
	for tool, out := range map[string]string{"get_finding": f.get(), "list_findings": f.list()} {
		for _, want := range wants {
			if !strings.Contains(out, want) {
				f.r.t.Errorf("%s lacks %s: %.2500s", tool, want, out)
			}
		}
		for _, never := range f.neverToSend {
			if strings.Contains(out, never) {
				f.r.t.Errorf("%s names a person (%s): %.2500s", tool, never, out)
			}
		}
	}
}

// An AI application learns of the reviewer and of who triaged only whether
// that is the person it acts for.
func TestMCP_FindingNamesNobody_Reviewer(t *testing.T) {
	f := newNamedPeople(t)
	f.say(`"reviewer":"nobody"`, `"triaged_by":"nobody"`)

	f.r.exec(`UPDATE findings SET reviewer_id = $2 WHERE id = $1`, f.finding, f.other.String())
	f.r.exec(`INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, changes)
		VALUES ($1, $2, 'status_changed', 'user', $3, '{"old_status":"new","new_status":"confirmed"}')`, f.r.tenantA.String(), f.finding, f.other.String())
	f.r.exec(`INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, changes)
		VALUES ($1, $2, 'reviewer_set', 'user', $3, jsonb_build_object('reviewer_id', $4::text, 'reviewer_name', 'Zelda Quorum'))`, f.r.tenantA.String(), f.finding, f.other.String(), f.other.String())
	f.say(`"reviewer":"somebody else"`, `"triaged_by":"somebody else"`)

	f.r.exec(`UPDATE findings SET reviewer_id = $2 WHERE id = $1`, f.finding, f.p.id.String())
	f.say(`"reviewer":"me"`)
}
