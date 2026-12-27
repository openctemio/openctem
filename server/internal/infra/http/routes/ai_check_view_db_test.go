package routes

import (
	"net/http"
	"strings"
	"testing"
)

// The one-by-one list and its number: for who may read the check, and only of
// the findings they may open. The time left is null while nothing is measured.
func TestAICheckRoutes_OneByOneAndTime_DB(t *testing.T) {
	h := newAICheckHarness(t)
	org := h.tenant()
	f1, a1 := h.scopedFinding(org)
	f2, a2 := h.scopedFinding(org)
	starter := h.person(org, []string{a1, a2}, checkPerms...)
	id := h.start(starter, f1, f2)
	h.answer(id, f1, "likely_false_positive", false)
	h.answer(id, f2, "likely_false_positive", false)
	h.exec(`UPDATE findings SET severity = 'critical' WHERE id IN ($1, $2)`, f1, f2)
	h.exec(`UPDATE ai_checks SET state = 'running' WHERE id = $1`, id)
	path := aiChecksPath + "/" + id

	type list struct {
		Items []struct {
			FindingID string `json:"finding_id"`
			Group     string `json:"group"`
			Answer    string `json:"answer"`
		} `json:"items"`
		Total int `json:"total"`
	}
	type view struct {
		Waiting int `json:"one_by_one_waiting"`
		Time    *struct {
			Left  *int64  `json:"seconds_left"`
			Basis *string `json:"basis"`
		} `json:"time"`
	}
	var l list
	h.into(h.expect(starter, http.MethodGet, path+"/one-by-one?per_page=1", "", http.StatusOK), &l)
	if l.Total != 2 || len(l.Items) != 1 || l.Items[0].Group == "" || l.Items[0].Answer != "likely_false_positive" {
		t.Fatalf("%+v", l)
	}
	h.expect(h.person(org, []string{a1}, checkPerms...), http.MethodGet, path+"/one-by-one", "", http.StatusNotFound) // not their check
	h.expect(h.member(h.tenant(), "admin"), http.MethodGet, path+"/one-by-one", "", http.StatusNotFound)

	h.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1 AND asset_id = $2`, starter.id, a2)
	l = list{}
	h.into(h.expect(starter, http.MethodGet, path+"/one-by-one", "", http.StatusOK), &l)
	if l.Total != 1 || len(l.Items) != 1 || l.Items[0].FindingID != f1 {
		t.Fatalf("%+v", l)
	}
	var v view
	body := h.expect(starter, http.MethodGet, path, "", http.StatusOK)
	h.into(body, &v)
	if v.Waiting != 1 || v.Time == nil || v.Time.Left != nil || v.Time.Basis != nil || !strings.Contains(body, `"seconds_left":null`) {
		t.Fatalf("%+v %s", v, body)
	}
}
