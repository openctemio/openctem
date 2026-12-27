package handler

// Who may make an automation act (docs/architecture/automations.md, Owner):
// its live runs act as the person who published it or switched it on, so a
// request without a person, a key of the organization, does neither. Such a
// key can still switch one off, and editing the draft changes nothing that
// acts.

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// byKey is a request of an API key with the permissions of user; the key
// belongs to them, or to the organization alone.
func (f *wfDB) byKey(user string, personal bool, method, body string, params map[string]string) *http.Request {
	r := f.as(user, method, body, params)
	ctx := context.WithValue(r.Context(), middleware.AuthProviderKey, middleware.AuthProviderAPIKey)
	ctx = context.WithValue(ctx, middleware.IsAdminKey, false)
	if !personal {
		ctx = context.WithValue(ctx, middleware.UserIDKey, "")
	}
	return r.WithContext(ctx)
}

func (f *wfDB) ownerAndState(wf string) (string, bool) {
	f.t.Helper()
	var owner string
	var on bool
	if err := f.raw.QueryRowContext(f.ctx, `SELECT COALESCE(created_by::text, ''), is_active FROM automations WHERE id = $1`, wf).Scan(&owner, &on); err != nil {
		f.t.Fatal(err)
	}
	return owner, on
}

func TestWorkflow_OnlyAPersonMakesItAct_DB(t *testing.T) {
	f := newWFDB(t)
	// Published by the administrator, whose data scope is the whole
	// organization, and switched off since.
	published := func(tag string) (string, map[string]string) {
		t.Helper()
		wf := f.create(tagFlow(tag))
		p := map[string]string{"id": wf}
		if s, b := f.call(f.h.Publish, f.as(f.admin, http.MethodPost, `{}`, p)); s != http.StatusOK {
			t.Fatalf("publish = %d %s", s, b)
		}
		if s, b := f.call(f.h.UpdateWorkflow, f.as(f.admin, http.MethodPut, `{"is_active":false}`, p)); s != http.StatusOK {
			t.Fatalf("switch off = %d %s", s, b)
		}
		return wf, p
	}
	const on = `{"is_active":true}`

	t.Run("a key without a person does not switch it on", func(t *testing.T) {
		wf, p := published("by-key")
		s, b := f.call(f.h.UpdateWorkflow, f.byKey(f.operator, false, http.MethodPut, on, p))
		if s != http.StatusForbidden || !strings.Contains(b, "signed-in person") {
			t.Errorf("switching on = %d %s, want 403", s, b)
		}
		owner, active := f.ownerAndState(wf)
		if !active {
			return
		}
		f.execute(f.eventRun(wf, f.fOut).ID)
		t.Errorf("it is on and acts as its former owner (%v): tags of a finding are %v", owner == f.admin, f.tagsOf(f.fOut))
	})

	t.Run("nor with other changes in the same request", func(t *testing.T) {
		wf, p := published("mixed")
		if s, b := f.call(f.h.UpdateWorkflow, f.byKey(f.operator, false, http.MethodPut, `{"name":"renamed","max_changes_per_run":7,"is_active":true}`, p)); s != http.StatusForbidden {
			t.Errorf("switching on = %d %s, want 403", s, b)
		}
		var name string
		if err := f.raw.QueryRowContext(f.ctx, `SELECT name FROM automations WHERE id = $1`, wf).Scan(&name); err != nil || name == "renamed" {
			t.Errorf("part of a refused request was stored: %q, %v", name, err)
		}
	})

	t.Run("nor publishes, rolls back or continues a paused run", func(t *testing.T) {
		wf, p := published("publish")
		if s, b := f.call(f.h.Publish, f.byKey(f.operator, false, http.MethodPost, `{}`, p)); s != http.StatusForbidden {
			t.Errorf("publish = %d %s, want 403", s, b)
		}
		var version string
		if err := f.raw.QueryRowContext(f.ctx, `SELECT id FROM automation_versions WHERE automation_id = $1`, wf).Scan(&version); err != nil {
			t.Fatal(err)
		}
		if s, b := f.call(f.h.Rollback, f.byKey(f.operator, false, http.MethodPost, `{}`, map[string]string{"id": wf, "version_id": version})); s != http.StatusForbidden {
			t.Errorf("rollback = %d %s, want 403", s, b)
		}
		if s, b := f.call(f.h.UpdateWorkflow, f.as(f.admin, http.MethodPut, on, p)); s != http.StatusOK {
			t.Fatalf("switch on = %d %s", s, b)
		}
		run := f.eventRun(wf, f.fIn)
		f.exec(`UPDATE automation_runs SET status = 'paused' WHERE id = $1`, run.ID.String())
		if s, b := f.call(f.h.ResumeRun, f.byKey(f.operator, false, http.MethodPost, `{}`, map[string]string{"id": run.ID.String()})); s != http.StatusForbidden {
			t.Errorf("continue a run = %d %s, want 403", s, b)
		}
		if err := f.svc.ResumeRun(f.ctx, shared.MustIDFromString(f.tenantA), shared.MustIDFromString(f.admin), run.ID); err != nil {
			t.Errorf("a person continues it: %v", err)
		}
	})

	t.Run("what a key edits on one that is on does not act", func(t *testing.T) {
		wf, p := published("kept")
		if s, b := f.call(f.h.UpdateWorkflow, f.as(f.admin, http.MethodPut, on, p)); s != http.StatusOK {
			t.Fatalf("switch on = %d %s", s, b)
		}
		nodes, edges := tagFlow("edited-by-key")
		if s, b := f.call(f.h.UpdateWorkflowGraph, f.byKey(f.operator, false, http.MethodPut, `{"nodes":`+nodes+`,"edges":`+edges+`}`, p)); s != http.StatusOK {
			t.Fatalf("edit the draft = %d %s", s, b)
		}
		f.exec(`UPDATE findings SET tags = '{}' WHERE id = $1`, f.fOut)
		f.execute(f.eventRun(wf, f.fOut).ID)
		if tags := f.tagsOf(f.fOut); !slices.Equal(tags, []string{"kept"}) {
			t.Errorf("tags = %v, want what the person published", tags)
		}
		// Back to simulate, the draft only simulates.
		if s, b := f.call(f.h.SetMode, f.byKey(f.operator, false, http.MethodPut, `{"mode":"simulate"}`, p)); s != http.StatusOK {
			t.Fatalf("simulate = %d %s", s, b)
		}
		f.exec(`UPDATE findings SET tags = '{}' WHERE id = $1`, f.fOut)
		f.execute(f.eventRun(wf, f.fOut).ID)
		if tags := f.tagsOf(f.fOut); len(tags) != 0 {
			t.Errorf("a simulation changed a finding: %v", tags)
		}
	})

	t.Run("a key switches off", func(t *testing.T) {
		wf, p := published("off")
		if s, b := f.call(f.h.UpdateWorkflow, f.as(f.admin, http.MethodPut, on, p)); s != http.StatusOK {
			t.Fatalf("switch on = %d %s", s, b)
		}
		if s, b := f.call(f.h.UpdateWorkflow, f.byKey(f.operator, false, http.MethodPut, `{"is_active":false}`, p)); s != http.StatusOK {
			t.Errorf("switch off = %d %s", s, b)
		}
		if _, active := f.ownerAndState(wf); active {
			t.Error("it is still on")
		}
	})

	for name, req := range map[string]func(string, map[string]string) *http.Request{
		"a personal key": func(b string, p map[string]string) *http.Request {
			return f.byKey(f.operator, true, http.MethodPut, b, p)
		},
		"a signed-in person": func(b string, p map[string]string) *http.Request { return f.as(f.operator, http.MethodPut, b, p) },
	} {
		t.Run(name+" switches it on and it acts as them", func(t *testing.T) {
			wf, p := published("as-person")
			if s, b := f.call(f.h.UpdateWorkflow, req(on, p)); s != http.StatusOK {
				t.Fatalf("switch on = %d %s", s, b)
			}
			if owner, active := f.ownerAndState(wf); !active || owner != f.operator {
				t.Errorf("on %v, owner %s; want the operator", active, owner)
			}
			f.exec(`UPDATE findings SET tags = '{}' WHERE id = $1`, f.fOut)
			f.execute(f.eventRun(wf, f.fOut).ID)
			if tags := f.tagsOf(f.fOut); len(tags) != 0 {
				t.Errorf("it changed a finding outside their data scope: %v", tags)
			}
		})
	}
}
