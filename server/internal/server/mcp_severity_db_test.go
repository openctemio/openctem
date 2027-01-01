package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The severity tool and the way back of what it changed
// (docs/specs/ai-acts.md, R8o and "Undo").

// approvals sets who decides what lowers a severity: off or all.
func (r *mcpPermRig) approvals(level string) {
	r.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'), '{finding_approvals}',
		jsonb_build_object('fp_approval', $2::text)) WHERE id = $1`, r.tenantA.String(), level)
}

func (r *mcpPermRig) withSeverity(p mcpPerson, severity string) string {
	id := r.newFinding(p)
	r.exec(`UPDATE findings SET severity = $2 WHERE id = $1`, id, severity)
	return id
}

// severity is what stands on the finding: the severity, what the scanners
// reported while an override stands, and who set the override.
func (r *mcpPermRig) severity(finding string) string {
	return r.one(`SELECT concat_ws('|', severity, COALESCE(source_severity, '-'), COALESCE(severity_overridden_by::text, '-'),
		(severity_overridden_at IS NOT NULL)::text) FROM findings WHERE id = $1`, finding)
}

func overrideOf(severity, source, who string) string {
	return strings.Join([]string{severity, source, who, "true"}, "|")
}

func scannerSays(severity string) string { return severity + "|-|-|false" }

func (r *mcpPermRig) severityCall(p mcpPerson, finding, severity string) string {
	return r.act(p, "request_severity", map[string]any{"finding_id": finding, "severity": severity, "reason": "the service is open to the internet"})
}

// severityRequest is the pending request of the finding: its id, what it asks
// for and the change it takes back.
func (r *mcpPermRig) severityRequest(finding string) (id, asks string) {
	id, asks, _ = strings.Cut(r.one(`SELECT COALESCE((SELECT concat_ws('|', id, requested_severity, restore::text, COALESCE(undo_change_id::text, '-'))
		FROM finding_severity_requests WHERE finding_id = $1 AND status = 'pending'), '')`, finding), "|")
	return id, asks
}

func (r *mcpPermRig) decideSeverity(p mcpPerson, finding, request, how string) {
	r.t.Helper()
	code, body := r.call(p.web, http.MethodPost, "/api/v1/findings/"+finding+"/severity-requests/"+request+"/"+how, map[string]any{"reason": "checked with the owner of the service"})
	if code != http.StatusOK {
		r.t.Fatalf("%s: %d %.400s", how, code, body)
	}
}

// A raise applies and is recorded; lowering waits for a second person, and
// the answer says that nothing has changed (R8o).
func TestRequestSeverity_RaiseAppliesLoweringWaits(t *testing.T) {
	r := newMCPRequestRig(t)
	r.approvals("all")
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	second := r.person(r.tenantA, r.slugA, "admin", writeScopes...)

	id := r.withSeverity(p, "medium")
	out := r.severityCall(p, id, "critical")
	rec := r.recordOf(id)
	if r.severity(id) != overrideOf("critical", "medium", p.id.String()) || !strings.Contains(out, `"applied"`) || rec.id == "" || !strings.Contains(out, rec.id) {
		t.Fatalf("raise: %s: %.600s", r.severity(id), out)
	}
	if got := r.one(`SELECT concat_ws('|', old_severity, new_severity, old_severity_override::text, new_severity_override::text)
		FROM mcp_ai_changes WHERE id = $1`, rec.id); got != "medium|critical|false|true" {
		t.Errorf("record: %s", got)
	}

	for _, who := range []mcpPerson{p, second} {
		id := r.withSeverity(who, "high")
		out := r.severityCall(who, id, "low")
		if r.severity(id) != scannerSays("high") || !strings.Contains(out, `"waiting"`) || !strings.Contains(out, "The severity has not changed") ||
			strings.Contains(out, "change_id") || r.one(`SELECT count(*)::text FROM mcp_ai_changes WHERE finding_id = $1`, id) != "0" {
			t.Fatalf("lowering: %s: %.600s", r.severity(id), out)
		}
		req, asks := r.severityRequest(id)
		if req == "" || asks != "low|false|-" {
			t.Fatalf("request: %s %s", req, asks)
		}
		// A second call files nothing more.
		if out := r.severityCall(who, id, "info"); r.severity(id) != scannerSays("high") || strings.Contains(out, `"requested"`) {
			t.Errorf("a second request: %.400s", out)
		}
		if who == p {
			r.decideSeverity(second, id, req, "approve")
			if r.severity(id) != overrideOf("low", "high", p.id.String()) {
				t.Errorf("approved: %s", r.severity(id))
			}
		}
	}
}

// Who may decide alone on the page decides alone here; the same person
// without findings:approve files a request.
func TestRequestSeverity_LowersOnlyForWhoMayDecideAlone(t *testing.T) {
	r := newMCPRequestRig(t)
	r.approvals("off")
	admin := r.person(r.tenantA, r.slugA, "admin", writeScopes...)
	member := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	r.onlyPerms(member, "findings:read", "findings:severity", "findings:request", "assets:read")

	id := r.withSeverity(admin, "high")
	if out := r.severityCall(admin, id, "low"); r.severity(id) != overrideOf("low", "high", admin.id.String()) {
		t.Errorf("alone: %s: %.600s", r.severity(id), out)
	}
	id = r.withSeverity(member, "high")
	if out := r.severityCall(member, id, "low"); r.severity(id) != scannerSays("high") || !strings.Contains(out, "The severity has not changed") {
		t.Errorf("without the right to approve: %s: %.600s", r.severity(id), out)
	}

	// Asked first: nothing before the press, then the same change.
	r.asking(admin)
	id = r.withSeverity(admin, "low")
	args := map[string]any{"finding_id": id, "severity": "critical", "reason": "the service is open to the internet"}
	if out := r.act(admin, "request_severity", args); confirmationID(out) == "" || r.severity(id) != scannerSays("low") {
		t.Fatalf("asks first: %s: %.600s", r.severity(id), out)
	}
	if out := r.confirmed(admin, "request_severity", args); r.severity(id) != overrideOf("critical", "low", admin.id.String()) {
		t.Errorf("after the press: %s: %.600s", r.severity(id), out)
	}
}

// Taking back a raise lowers the severity: where a second person must agree it
// becomes a request, and the change counts as taken back only once approved.
// No override stood before, so none stands after.
func TestUndoSeverity_ARaiseWaitsForTheSecondPerson(t *testing.T) {
	r := newMCPRequestRig(t)
	r.approvals("all")
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	second := r.person(r.tenantA, r.slugA, "admin", writeScopes...)
	id := r.withSeverity(p, "medium")
	r.severityCall(p, id, "critical")
	rec, raised := r.recordOf(id), r.severity(id)

	out := r.act(p, "undo_change", map[string]any{"change_ids": []string{rec.id}})
	if r.severity(id) != raised || r.undone(rec.id) != "" || !strings.Contains(out, `"result":"waiting_for_approval"`) ||
		!strings.Contains(out, `"waiting"`) || !strings.Contains(out, "Nothing has changed") {
		t.Fatalf("undo: %s: %.600s", r.severity(id), out)
	}
	req, asks := r.severityRequest(id)
	if asks != "medium|true|"+rec.id {
		t.Fatalf("request: %s", asks)
	}
	// Asked again, it still waits and no second request is filed.
	if code, got := r.undo(p.web, rec.run, rec.id); code != http.StatusOK || got[rec.id].Result != "waiting_for_approval" {
		t.Errorf("again: %d %+v", code, got)
	}
	r.decideSeverity(second, id, req, "approve")
	if r.severity(id) != scannerSays("medium") || r.undone(rec.id) != p.id.String() {
		t.Fatalf("approved: %s, undone by %q", r.severity(id), r.undone(rec.id))
	}
	if code, got := r.undo(p.web, rec.run, rec.id); code != http.StatusOK || got[rec.id].Result != "already_undone" {
		t.Errorf("after: %d %+v", code, got)
	}

	// Rejected: the raise stays and can be taken back again.
	id = r.withSeverity(p, "medium")
	r.severityCall(p, id, "critical")
	rec = r.recordOf(id)
	r.undo(p.web, rec.run, rec.id)
	req, _ = r.severityRequest(id)
	r.decideSeverity(second, id, req, "reject")
	if r.severity(id) != overrideOf("critical", "medium", p.id.String()) || r.undone(rec.id) != "" {
		t.Errorf("rejected: %s, undone by %q", r.severity(id), r.undone(rec.id))
	}
}

// Taking back several raises sends each approver one notice, from the page and
// from the tool, and its link lists exactly the findings that wait.
func TestUndoSeverity_OneNoticeForEachApprover(t *testing.T) {
	r := newMCPRequestRig(t)
	r.approvals("all")
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	second := r.person(r.tenantA, r.slugA, "admin", writeScopes...)
	notices := func() string {
		return r.one(`SELECT COALESCE(string_agg(concat_ws('|', message_code, message_params->>'count', url), ';'), '')
			FROM notifications WHERE tenant_id = $1 AND audience_id = $2 AND notification_type = 'finding_approval'`, r.tenantA.String(), second.id.String())
	}
	link := "/findings?org=" + r.tenantA.String() + "&pending_severity_change=true&state=all"

	for _, how := range []string{"page", "tool"} {
		r.exec(`DELETE FROM notifications WHERE tenant_id = $1`, r.tenantA.String())
		var ids, changes []string
		run := ""
		for range 3 {
			id := r.withSeverity(p, "medium")
			r.severityCall(p, id, "critical")
			rec := r.recordOf(id)
			ids, changes, run = append(ids, id), append(changes, rec.id), rec.run
		}
		if how == "page" {
			// One run holds them all.
			r.exec(`UPDATE mcp_ai_changes SET run_id = $1 WHERE id = ANY($2::uuid[])`, run, "{"+strings.Join(changes, ",")+"}")
			if code, got := r.undo(p.web, run, changes...); code != http.StatusOK || got[changes[0]].Result != "waiting_for_approval" {
				t.Fatalf("undo: %d %+v", code, got)
			}
		} else {
			r.act(p, "undo_change", map[string]any{"change_ids": changes})
		}
		if got := notices(); got != "finding.severity_request.requested_many|3|"+link {
			t.Errorf("%s: notices %q", how, got)
		}
		code, body := r.call(second.web, http.MethodGet, "/api/v1/findings?pending_severity_change=true&state=all&per_page=100", nil)
		for _, id := range ids {
			if code != http.StatusOK || !strings.Contains(body, id) {
				t.Errorf("%s: %s is not behind the link: %d", how, id, code)
			}
			req, _ := r.severityRequest(id)
			r.decideSeverity(second, id, req, "approve")
		}
		if _, body := r.call(second.web, http.MethodGet, "/api/v1/findings?pending_severity_change=true&state=all", nil); strings.Contains(body, ids[0]) {
			t.Errorf("%s: a decided request is still listed", how)
		}
	}
}

// The override comes back exactly: none where none stood, also when the
// scanners changed their mind since; the earlier one where one stood, also
// when it says the same as the scanners.
func TestUndoSeverity_TheOverrideComesBackExactly(t *testing.T) {
	r := newMCPRequestRig(t)
	r.approvals("off")
	admin := r.person(r.tenantA, r.slugA, "admin", writeScopes...)
	other := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	me := admin.id.String()
	override := func(id, source string) {
		r.exec(`UPDATE findings SET source_severity = $2, severity_override_reason = 'seen by hand', severity_overridden_by = $3,
			severity_overridden_at = now() - interval '1 day' WHERE id = $1`, id, source, other.id.String())
	}
	for _, c := range []struct {
		name, before, source string // source: an override stood over it
		to, later, want      string // later: what the scanners report meanwhile
	}{
		{name: "raised, no override before", before: "medium", to: "critical", want: scannerSays("medium")},
		{name: "lowered, no override before", before: "high", to: "low", want: scannerSays("high")},
		{name: "the scanners report another one since", before: "medium", to: "critical", later: "high", want: scannerSays("high")},
		{name: "a person's override before", before: "low", source: "high", to: "critical", want: overrideOf("low", "high", me)},
		{name: "a person's override that equals the source", before: "medium", source: "medium", to: "critical", want: overrideOf("medium", "medium", me)},
		{name: "restored from a person's override", before: "low", source: "high", to: "restore", want: overrideOf("low", "high", me)},
		{name: "restored at the same severity", before: "medium", source: "medium", to: "restore", want: overrideOf("medium", "medium", me)},
	} {
		t.Run(c.name, func(t *testing.T) {
			r.t = t
			id := r.withSeverity(admin, c.before)
			if c.source != "" {
				override(id, c.source)
			}
			before := r.severity(id)
			out := r.severityCall(admin, id, c.to)
			if r.severity(id) == before {
				t.Fatalf("no change: %s: %.600s", before, out)
			}
			if c.later != "" {
				r.exec(`UPDATE findings SET source_severity = $2 WHERE id = $1`, id, c.later)
			}
			rec := r.recordOf(id)
			code, got := r.undo(admin.web, rec.run, rec.id)
			if code != http.StatusOK || got[rec.id].Result != "undone" || r.severity(id) != c.want || r.undone(rec.id) != me {
				t.Errorf("%d %+v: %s, want %s", code, got, r.severity(id), c.want)
			}
		})
	}
}

// Undo leaves a severity somebody changed since, one with another request
// open, and one the person may not change.
func TestUndoSeverity_LeavesWhatItMayNotTouch(t *testing.T) {
	r := newMCPRequestRig(t)
	r.approvals("all")
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	raise := func() (string, aiRecord) {
		id := r.withSeverity(p, "medium")
		r.severityCall(p, id, "high")
		return id, r.recordOf(id)
	}
	want := func(name string, rec aiRecord, id, result string) {
		t.Helper()
		before := r.severity(id)
		code, got := r.undo(p.web, rec.run, rec.id)
		if code != http.StatusOK || got[rec.id].Result != result || r.severity(id) != before || r.undone(rec.id) != "" {
			t.Errorf("%s: %d %+v, now %s", name, code, got, r.severity(id))
		}
	}
	patch := func(id, severity string) {
		t.Helper()
		if code, body := r.call(p.web, http.MethodPatch, "/api/v1/findings/"+id+"/severity",
			map[string]any{"severity": severity, "reason": "looked at it again on the page"}); code >= 300 {
			t.Fatalf("on the page: %d %.300s", code, body)
		}
	}

	id, rec := raise()
	patch(id, "critical")
	want("changed since", rec, id, "changed")

	id, rec = raise()
	patch(id, "low")
	want("another request", rec, id, "severity_request_open")

	id, rec = raise()
	r.onlyPerms(p, "findings:read", "findings:status", "findings:write", "assets:read")
	want("no right to the severity", rec, id, "not_allowed")
}

// A finding of another organization does not exist for the tool.
func TestRequestSeverity_OtherTenant(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "admin", writeScopes...)
	if out := r.severityCall(p, shared.NewID().String(), "high"); !strings.Contains(out, "not_found") {
		t.Errorf("unknown: %.300s", out)
	}
}
