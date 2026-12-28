package routes

import (
	"encoding/json"
	"net/http"
	"testing"
)

// Creating, changing and deleting an asset group each leave one audit entry
// with the person and the values before and after, for a single group and in
// bulk; a refused request leaves none.
func TestAssetGroupChangesNameThePerson_DB(t *testing.T) {
	w := newScanWorld(t)
	const base = "/api/v1/asset-groups"

	id := decodeID(t, w.expect(w.admin, http.MethodPost, base+"/",
		`{"name":"World web","environment":"production","criticality":"high","owner":"Web team","owner_email":"web@example.com"}`, http.StatusCreated))
	w.expect(w.admin, http.MethodPut, base+"/"+id,
		`{"name":"World web 2","criticality":"low","owner":"Shop team","owner_email":"shop@example.com"}`, http.StatusOK)
	w.expect(w.admin, http.MethodPatch, base+"/bulk",
		`{"group_ids":["`+id+`","`+w.foreign+`"],"update":{"environment":"staging","criticality":"medium"}}`, http.StatusOK)

	// Refused: a viewer, another organization, and a member who cannot see
	// the group's asset.
	w.expect(w.viewer, http.MethodPut, base+"/"+id, `{"name":"x"}`, http.StatusForbidden)
	w.expect(w.otherOwner, http.MethodPut, base+"/"+id, `{"name":"x"}`, http.StatusNotFound)
	w.expect(w.member, http.MethodPut, base+"/"+w.hiddenGroup, `{"name":"x"}`, http.StatusNotFound)
	w.expect(w.member, http.MethodPut, base+"/"+w.visibleGroup, `{"criticality":"critical"}`, http.StatusOK)

	w.expect(w.admin, http.MethodDelete, base+"/"+id, "", http.StatusNoContent)

	rows := w.auditRows(w.org, "asset_group.")
	requireAudited(t, rows, id, []auditRow{
		{action: "asset_group.created", actor: w.admin.id, after: map[string]any{
			"name": "World web", "environment": "production", "criticality": "high", "owner": "Web team"}},
		{action: "asset_group.updated", actor: w.admin.id, severity: "medium",
			before: map[string]any{"name": "World web", "criticality": "high", "owner": "Web team"},
			after:  map[string]any{"name": "World web 2", "criticality": "low", "owner": "Shop team", "owner_email_changed": true}},
		{action: "asset_group.updated", actor: w.admin.id,
			before: map[string]any{"environment": "production", "criticality": "low"},
			after:  map[string]any{"environment": "staging", "criticality": "medium"}},
		{action: "asset_group.deleted", actor: w.admin.id},
	})
	requireAudited(t, rows, w.visibleGroup, []auditRow{
		{action: "asset_group.updated", actor: w.member.id,
			before: map[string]any{"criticality": "medium"}, after: map[string]any{"criticality": "critical"}},
	})
	requireAudited(t, rows, w.hiddenGroup, nil)
	if n := len(w.auditRows(w.other, "asset_group.")); n != 0 {
		t.Fatalf("%d entries in the other organization", n)
	}
	// The address itself stays out of the log.
	var raw string
	if err := w.db.QueryRowContext(t.Context(), `SELECT COALESCE(string_agg(changes::text, ' '), '') FROM audit_logs WHERE tenant_id = $1 AND action LIKE 'asset_group.%' AND changes::text LIKE '%@example.com%'`,
		w.org).Scan(&raw); err != nil || raw != "" {
		t.Fatalf("an owner address is in the audit log: %q (%v)", raw, err)
	}
}

// A change that was stored leaves its entry also when reading the group back
// for the caller fails, for one group and in bulk.
func TestAssetGroupStoredChangeIsRecordedWhenTheAnswerFails_DB(t *testing.T) {
	w := newScanWorld(t)
	const base = "/api/v1/asset-groups"
	w.groupStore.readBackFails = true
	w.expect(w.member, http.MethodPut, base+"/"+w.visibleGroup, `{"criticality":"critical"}`, http.StatusInternalServerError)
	w.expect(w.member, http.MethodPatch, base+"/bulk",
		`{"group_ids":["`+w.visibleGroup+`"],"update":{"criticality":"low"}}`, http.StatusOK)
	requireAudited(t, w.auditRows(w.org, "asset_group."), w.visibleGroup, []auditRow{
		{action: "asset_group.updated", actor: w.member.id,
			before: map[string]any{"criticality": "medium"}, after: map[string]any{"criticality": "critical"}},
		{action: "asset_group.updated", actor: w.member.id,
			before: map[string]any{"criticality": "critical"}, after: map[string]any{"criticality": "low"}},
	})
}

// Adding and taking out members changes what scans of the group cover and
// what teams see: one entry each, with the person and the assets named.
func TestAssetGroupMembersNameThePerson_DB(t *testing.T) {
	w := newScanWorld(t)
	path := "/api/v1/asset-groups/" + w.hiddenGroup + "/assets"
	body := `{"asset_ids":["` + w.visible + `"]}`
	w.expect(w.admin, http.MethodPost, path, body, http.StatusOK)
	w.expect(w.admin, http.MethodDelete, path, body, http.StatusOK)
	requireAudited(t, w.auditRows(w.org, "asset_group."), w.hiddenGroup, []auditRow{
		{action: "asset_group.updated", actor: w.admin.id}, {action: "asset_group.updated", actor: w.admin.id},
	})
	var raw []byte
	if err := w.db.QueryRowContext(t.Context(), `SELECT metadata FROM audit_logs WHERE tenant_id = $1 AND action = 'asset_group.updated' ORDER BY logged_at LIMIT 1`,
		w.org).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var meta struct {
		AssetIDs []string `json:"asset_ids"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil || len(meta.AssetIDs) != 1 || meta.AssetIDs[0] != w.visible {
		t.Fatalf("metadata %s (%v)", raw, err)
	}
}
