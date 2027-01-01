package routes

import (
	"context"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ai_checked=true ("Checked by AI") lists the findings with a result that
// still holds, within the caller's data scope and organization; false lists
// every other one. Findings that stay with people are never checked, also
// where a row says so. While a fix is reported, only a result about the fix or
// one that says what is missing counts.
func TestFindingsList_AIChecked(t *testing.T) {
	h := newGroupScopeHarness(t)
	tid := h.tenant.String()
	finding := func(tenant, asset, source string) shared.ID {
		id := shared.NewID()
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			VALUES ($1::uuid, $2, $3, $4, 'ai-tool', 'ai finding', 'high', $1::text, 'new')`, id.String(), tenant, asset, source)
		return id
	}
	label := func(tenant string) string {
		id := shared.NewID().String()
		h.exec(`INSERT INTO via_labels (id, tenant_id, kind, ref, name, fingerprint) VALUES ($1::uuid, $2, 'connected', 'app', 'App', sha256($1::text::bytea))`, id, tenant)
		return id
	}
	stored := func(tenant string, f shared.ID, via, result, ended string) {
		h.exec(`INSERT INTO finding_ai_results (tenant_id, finding_id, source, result, known_by, via_id, ended_at, ended_why)
			SELECT $1::uuid, $2::uuid, 'comment', $5, 'code', set_config('openctem.via_label', $3, true)::uuid, CASE WHEN $4 <> '' THEN now() END, NULLIF($4, '')`, tenant, f.String(), via, ended, result)
	}
	result := func(tenant string, f shared.ID, via, ended string) { stored(tenant, f, via, "real", ended) }
	via := label(tid)
	checked, stale, never := finding(tid, h.assetA.String(), "sast"), finding(tid, h.assetA.String(), "sast"), finding(tid, h.assetA.String(), "sast")
	outOfScope, people := finding(tid, h.assetB.String(), "sast"), finding(tid, h.assetA.String(), "red_team")
	result(tid, checked, via, "")
	result(tid, stale, via, "severity_changed")
	result(tid, outOfScope, via, "")
	result(tid, people, via, "")
	fixLate, fixChecked := finding(tid, h.assetA.String(), "sast"), finding(tid, h.assetA.String(), "sast")
	h.exec(`UPDATE findings SET status = 'fix_applied' WHERE id = ANY(ARRAY[$1, $2]::uuid[])`, fixLate.String(), fixChecked.String())
	result(tid, fixLate, via, "")
	stored(tid, fixChecked, via, "fix_holds", "")

	other, otherAsset := shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other.String(), "ai-"+other.String())
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other.String())
	})
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'ai-other.example', 'domain')`, otherAsset.String(), other.String())
	result(other.String(), finding(other.String(), otherAsset.String(), "sast"), label(other.String()), "")

	owner, member := flCaller{"owner", h.owner, true}, flCaller{"memberA", h.memberA, false}
	for _, c := range []struct {
		caller flCaller
		value  string
		want   []shared.ID
	}{
		{owner, "true", []shared.ID{checked, outOfScope, fixChecked}},
		{member, "true", []shared.ID{checked, fixChecked}},
		{owner, "false", []shared.ID{stale, never, people, fixLate}},
		{member, "false", []shared.ID{stale, never, people, fixLate}},
	} {
		ids, _, _ := h.listIDs(t, c.caller, "ai_checked="+c.value+"&state=all&tool_name=ai-tool")
		got, want := slices.Clone(ids), []string{}
		for _, id := range c.want {
			want = append(want, id.String())
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: ai_checked=%s = %v, want %v", c.caller.name, c.value, got, want)
		}
	}
}
