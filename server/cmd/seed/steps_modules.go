package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Steps for tenant write routes the OpenAPI document does not describe. Each
// module creates one minimal and one fully filled row (edge-case and
// maximum-length text), then moves it through its lifecycle where it has one.

func init() {
	apiSteps = append(apiSteps,
		Step{Order: 50, Name: "pentest-campaigns", Run: stepPentest},
		Step{Order: 51, Name: "remediation-campaigns", Run: stepRemediationCampaigns},
		Step{Order: 52, Name: "compensating-controls", Run: stepCompensatingControls},
		Step{Order: 53, Name: "business-services-units", Run: stepBusiness},
		Step{Order: 54, Name: "attacker-profiles", Run: stepAttackerProfiles},
		Step{Order: 55, Name: "ctem-cycles", Run: stepCTEMCycles},
		Step{Order: 56, Name: "groups-rules-assignment", Run: stepGroupRules},
		Step{Order: 57, Name: "iocs", Run: stepIOCs},
		Step{Order: 58, Name: "asset-owners-relationships", Run: stepAssetLinks},
		Step{Order: 59, Name: "control-tests", Run: stepControlTests},
		Step{Order: 60, Name: "finding-subroutes", Run: stepFindingSubroutes},
		Step{Order: 61, Name: "tenant-settings", Run: stepTenantSettings},
		Step{Order: 62, Name: "report-schedules", Run: stepReportSchedules},
		Step{Order: 63, Name: "relationship-suggestions", Run: stepSuggestions},
	)
}

// Literals shared by the module steps.
const (
	kDescription   = "description"
	kStatus        = "status"
	kTags          = "tags"
	kAssetIDs      = "asset_ids"
	kAssetID       = "asset_id"
	kUserID        = "user_id"
	kTitle         = "title"
	kType          = "type"
	kRole          = "role"
	kSeverity      = "severity"
	kCriticality   = "criticality"
	kPriority      = "priority"
	kOwnerName     = "owner_name"
	kOwnerEmail    = "owner_email"
	kStartDate     = "start_date"
	kEndDate       = "end_date"
	kFindingIDs    = "finding_ids"
	kTestResult    = "test_result"
	kEvidence      = "test_evidence"
	kOwnership     = "ownership_type"
	dateStart      = "2026-03-01"
	dateEnd        = "2026-06-30"
	stampStart     = "2026-03-01T09:00:00Z"
	stampEnd       = "2026-06-30T17:00:00Z"
	statusActive   = "active"
	statusDraft    = "draft"
	critHigh       = "high"
	critMedium     = "medium"
	critLow        = "low"
	collUsers      = "members"
	collCampaigns  = "pentest/campaigns"
	collGroups     = "groups"
	collFindings   = tblFindings
	pathPentest    = "/pentest/campaigns"
	pathRemCamp    = "/remediation/campaigns"
	pathCompCtl    = "/compensating-controls"
	pathBizSvc     = "/business-services"
	pathBizUnit    = "/business-units"
	pathCycles     = "/ctem-cycles"
	pathGroups     = "/groups"
	pathAssets     = "/assets"
	pathFindings   = "/findings"
	pathSettings   = "/settings/"
	ownerPrimary   = "primary"
	modCIDR        = "cidr"
	modNotes       = "notes"
	modEdge        = "edge"
	modAPI         = "api"
	modAffected    = "affected_assets"
	modCritical    = "critical"
	modConfirmed   = "confirmed"
	modFalsePos    = "false_positive"
	modControlType = "control_type"
	modDependsOn   = "depends_on"
	modISO         = "iso27001"
	modProfileType = "profile_type"
	modConfidence  = "confidence"
	modFramework   = "framework"
	modNote        = "note"
	modClosure     = "closure_reason"
	modTZ          = "Asia/Ho_Chi_Minh"
	modLabel       = "label"
	modCron        = "cron_expression"
	modRepFindings = "findings"
)

// writer sends the writes of one step and counts what succeeded. A 409 means
// an earlier run created the row, and counts as done; any other refusal is
// recorded for the report and the step goes on.
type writer struct {
	s     *Seeder
	step  string
	ok    int
	quiet bool // refusals are not recorded
}

// call sends one write and returns the answer's object (nil when there is none).
func (w *writer) call(ctx context.Context, method, path string, body any) (M, bool) {
	var out any
	err := w.s.owner.Do(ctx, method, path, body, &out, true, nil)
	if err == nil {
		w.ok++
		m, _ := out.(M)
		return m, true
	}
	var ae *APIError
	if asAPIError(err, &ae) {
		if ae.Status == http.StatusConflict {
			w.ok++
			return nil, false
		}
		if !w.quiet {
			w.s.Log.Record(w.step, method, path, ae.Status, ae.Body, body)
		}
	}
	return nil, false
}

// create posts a row and remembers its id under coll.
func (w *writer) create(ctx context.Context, path, coll string, body any) string {
	m, ok := w.call(ctx, http.MethodPost, path, body)
	if !ok {
		return ""
	}
	id := idOf(m)
	w.s.remember(coll, id)
	return id
}

// listIDs reads a collection and returns the ids of its rows, taking idKey
// from each row when present, else "id".
func (w *writer) listIDs(ctx context.Context, path, idKey string) []string {
	var out any
	if err := w.s.owner.Do(ctx, http.MethodGet, path, nil, &out, true, nil); err != nil {
		return nil
	}
	var rows []any
	switch v := out.(type) {
	case []any:
		rows = v
	case M:
		for _, k := range []string{"data", "items", "members", "assets", tblFindings, "groups"} {
			if a, ok := v[k].([]any); ok {
				rows = a
				break
			}
		}
	}
	var ids []string
	for _, r := range rows {
		m, ok := r.(M)
		if !ok {
			continue
		}
		id, _ := m[idKey].(string)
		if id == "" {
			id, _ = m["id"].(string)
		}
		if id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// assetIDs returns up to n asset ids, from earlier steps or the inventory.
func (w *writer) assetIDs(ctx context.Context, n int) []string {
	ids := w.s.idsOf(tblAssets)
	if len(ids) == 0 {
		ids = w.listIDs(ctx, "/assets?per_page=50", "id")
	}
	return firstN(ids, n)
}

// findingIDs returns up to n finding ids.
func (w *writer) findingIDs(ctx context.Context, n int) []string {
	ids := w.s.idsOf(collFindings)
	if len(ids) == 0 {
		ids = w.listIDs(ctx, "/findings?per_page=50", "id")
	}
	return firstN(ids, n)
}

// memberIDs returns the user ids of the tenant's members.
func (w *writer) memberIDs(ctx context.Context) []string {
	ids := w.s.idsOf(collUsers)
	if len(ids) == 0 {
		ids = w.listIDs(ctx, "/tenants/"+w.s.O.TenantSlug+"/members?per_page=100", kUserID)
		for _, id := range ids {
			w.s.remember(collUsers, id)
		}
	}
	return ids
}

// groupIDs returns the ids of the groups this step file created or finds.
func (w *writer) groupIDs(ctx context.Context) []string {
	ids := w.s.idsOf(collGroups)
	if len(ids) == 0 {
		ids = w.listIDs(ctx, "/groups?per_page=50", "id")
	}
	return ids
}

func firstN(ids []string, n int) []string {
	if len(ids) > n {
		return ids[:n]
	}
	return ids
}

func nth(ids []string, i int) string {
	if len(ids) == 0 {
		return ""
	}
	return ids[i%len(ids)]
}

func newWriter(s *Seeder, step string) *writer { return &writer{s: s, step: step} }

// --- pentest campaigns -------------------------------------------------

func pentestCampaignBodies() []M {
	return []M{
		{kName: "Seedfull minimal campaign"},
		{
			kName: EdgeText(4, 255), kDescription: MaxText(5000), "methodology": EdgeText(3, 255), "client_name": EdgeText(1, 255),
			kStartDate: stampStart, kEndDate: stampEnd,
			"objectives":          []string{EdgeText(0, 500), EdgeText(2, 500), MaxText(500)},
			"scope_items":         []M{{kType: modDomain, modValue: "seedfull-scope.example.com"}, {kType: modCIDR, modValue: "198.51.100.0/24"}},
			"rules_of_engagement": M{"hours": "09:00-17:00", modNotes: EdgeText(11, 500), "contact": Email("roe", 1)},
			"tags":                []string{seedWord, modEdge, EdgeText(5, 100)},
			"approach":            "grey_box", "environment": "staging", "tlp": "amber",
			"completion_required_signoffs": 1, "completion_signoff_roles": []string{"lead"},
			"targets": []string{"web", modAPI},
		},
		{kName: EdgeText(7, 255), kDescription: EdgeText(8, 5000), "approach": "black_box", "environment": "production", "tlp": "green", kTags: []string{"canceled-sample"}},
	}
}

func pentestFindingBodies(assets []string) []M {
	out := make([]M, 0, 6)
	out = append(out, M{kTitle: "Seedfull minimal pentest finding", kSeverity: critMedium, modAffected: []string{"seedfull-untargeted.example.com"}})
	for i, sev := range []string{modCritical, critHigh, critMedium, critLow, "info"} {
		b := M{
			kTitle: EdgeText(i, 500), kDescription: MaxText(10000), kSeverity: sev,
			"cvss_score": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "cvss_version": "3.1",
			"cwe_id": "CWE-79", "cve_id": "CVE-2024-0001", "owasp_category": "A03:2021", "mitre_technique_id": "T1190", "mitre_tactic": "initial-access",
			"steps_to_reproduce": []string{EdgeText(i+1, 2000), EdgeText(i+2, 2000)},
			"poc_code":           EdgeText(i+4, 50000),
			"business_impact":    MaxText(5000), "technical_impact": EdgeText(i, 5000), "remediation_guidance": MaxText(10000),
			"remediation_deadline": stampEnd,
			modAffected:            []string{"app.seedfull.example.com", EdgeText(i, 500)},
			"reference_urls":       []string{"https://example.com/advisory/" + fmt.Sprint(i)},
			kTags:                  []string{seedWord, EdgeText(i, 100)},
			"proof_basis":          "executed_lab",
		}
		b[kTags] = []string{seedWord, Truncate(EdgeText(i, 0), 30)}
		if a := nth(assets, i); a != "" {
			b[kAssetID] = a
		}
		out = append(out, b)
	}
	return out
}

// pentestSetup lets campaigns start without an uploaded authorization letter.
func pentestSetup(ctx context.Context, w *writer) {
	w.call(ctx, http.MethodPatch, "/tenants/"+w.s.O.TenantSlug+"/settings/pentest", M{"require_authorization_before_start": false})
}

func pentestMembers(ctx context.Context, w *writer, camp string, users []string) {
	roles := []string{"tester", "reviewer", "observer", "client", "tester"}
	for i, u := range firstN(users, 6) {
		role := roles[i%len(roles)]
		if _, ok := w.call(ctx, http.MethodPost, pathPentest+"/"+camp+"/members", M{kUserID: u, kRole: role}); ok && i == 0 {
			w.call(ctx, http.MethodPatch, pathPentest+"/"+camp+"/members/"+u, M{kRole: "reviewer"})
		}
	}
}

func pentestFindings(ctx context.Context, w *writer, camp string, assets []string) []string {
	var ids []string
	for _, b := range pentestFindingBodies(assets) {
		if id := w.create(ctx, pathPentest+"/"+camp+"/findings", "pentest/findings", b); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// pentestFindingMoves walks findings through the status graph, one path each.
func pentestFindingMoves(ctx context.Context, w *writer, ids []string) {
	paths := [][]string{
		{modInReview, modConfirmed, modInProgress, modFixApplied, modResolved},
		{modInReview, modFalsePos},
		{modInReview, "accepted"},
		{modInReview, modConfirmed, modFalsePos, statusDraft},
		{modInReview, modConfirmed, modInProgress},
	}
	for i, id := range ids {
		if i >= len(paths) {
			break
		}
		for _, st := range paths[i] {
			body := M{kStatus: st}
			if st == modConfirmed {
				body["proof_basis"] = "executed_lab"
			}
			if _, ok := w.call(ctx, http.MethodPatch, "/pentest/findings/"+id+"/status", body); !ok {
				break
			}
		}
	}
	if len(ids) > 1 {
		w.call(ctx, http.MethodPatch, "/pentest/findings/"+ids[len(ids)-1]+"/status", M{kStatus: "duplicate", "duplicate_of": ids[0]})
	}
	if len(ids) > 0 {
		w.call(ctx, http.MethodPut, "/pentest/findings/"+ids[0], M{kTitle: EdgeText(9, 500), kSeverity: critHigh, kDescription: EdgeText(3, 10000), modAffected: []string{"edited.seedfull.example.com"}})
	}
}

func pentestCampaignMoves(ctx context.Context, w *writer, camps []string) {
	move := func(id, st, reason string) bool {
		body := M{kStatus: st}
		if reason != "" {
			body[modReason] = reason
		}
		_, ok := w.call(ctx, http.MethodPatch, pathPentest+"/"+id+"/status", body)
		return ok
	}
	if len(camps) > 0 {
		move(camps[0], "reporting", "")
	}
	if len(camps) > 1 {
		move(camps[1], "on_hold", EdgeText(0, 500))
	}
	if len(camps) > 2 {
		move(camps[2], "canceled", EdgeText(1, 500))
	}
	if len(camps) > 0 {
		w.call(ctx, http.MethodPut, pathPentest+"/"+camps[0], M{kName: "Seedfull campaign renamed", kDescription: EdgeText(2, 5000)})
	}
}

func stepPentest(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "pentest-campaigns")
	pentestSetup(ctx, w)
	users := w.memberIDs(ctx)
	assets := w.assetIDs(ctx, 6)
	var camps []string
	for i, b := range pentestCampaignBodies() {
		if i == 1 && len(assets) > 0 {
			b[kAssetIDs] = firstN(assets, 3)
		}
		id := w.create(ctx, pathPentest, collCampaigns, b)
		if id == "" {
			continue
		}
		camps = append(camps, id)
		if i < 2 {
			pentestMembers(ctx, w, id, users)
			w.call(ctx, http.MethodPatch, pathPentest+"/"+id+"/status", M{kStatus: modInProgress})
			pentestFindingMoves(ctx, w, pentestFindings(ctx, w, id, assets))
		}
	}
	pentestCampaignMoves(ctx, w, camps)
	return w.ok, nil
}

// --- remediation campaigns --------------------------------------------

func stepRemediationCampaigns(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "remediation-campaigns")
	users := w.memberIDs(ctx)
	bodies := []M{
		{kName: "Seedfull minimal remediation campaign"},
		{
			kName: EdgeText(4, 200), kDescription: MaxText(2000), kPriority: modCritical, kStartDate: dateStart, "due_date": dateEnd,
			kTags: []string{seedWord, EdgeText(5, 50)}, "assigned_to": nth(users, 1),
		},
		{kName: EdgeText(8, 200), kDescription: EdgeText(9, 2000), kPriority: critLow},
	}
	var ids []string
	for _, b := range bodies {
		if b["assigned_to"] == "" {
			delete(b, "assigned_to")
		}
		if id := w.create(ctx, pathRemCamp, "remediation/campaigns", b); id != "" {
			ids = append(ids, id)
		}
	}
	for i, id := range ids {
		w.call(ctx, http.MethodPatch, pathRemCamp+"/"+id, M{kDescription: EdgeText(i+2, 2000), kPriority: critHigh})
	}
	if len(ids) > 0 && moveOK(ctx, w, pathRemCamp+"/"+ids[0]+"/status", statusActive) {
		moveOK(ctx, w, pathRemCamp+"/"+ids[0]+"/status", "completed")
	}
	if len(ids) > 1 {
		moveOK(ctx, w, pathRemCamp+"/"+ids[1]+"/status", statusActive)
	}
	if len(ids) > 2 {
		moveOK(ctx, w, pathRemCamp+"/"+ids[2]+"/status", "canceled")
	}
	return w.ok, nil
}

func moveOK(ctx context.Context, w *writer, path, status string) bool {
	_, ok := w.call(ctx, http.MethodPatch, path, M{kStatus: status})
	return ok
}

// --- compensating controls --------------------------------------------

func stepCompensatingControls(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "compensating-controls")
	assets, findings := w.assetIDs(ctx, 4), w.findingIDs(ctx, 4)
	bodies := []M{
		{kName: "Seedfull minimal control", modControlType: "other", modReduction: 0.2},
		{
			kName: EdgeText(4, 200), kDescription: MaxText(2000), modControlType: "segmentation", kStatus: statusActive,
			modReduction: 0.5, "expires_at": time.Now().UTC().AddDate(0, 6, 0).Format(time.RFC3339),
		},
		{kName: EdgeText(3, 200), kDescription: EdgeText(2, 2000), modControlType: "detection", kStatus: "untested", modReduction: 0.1},
	}
	var ids []string
	for _, b := range bodies {
		if id := w.create(ctx, pathCompCtl, "compensating-controls", b); id != "" {
			ids = append(ids, id)
		}
	}
	results := []string{"pass", "fail", "partial"}
	for i, id := range ids {
		base := pathCompCtl + "/" + id
		if len(assets) > 0 {
			w.call(ctx, http.MethodPost, base+"/assets", M{kAssetIDs: assets})
		}
		if len(findings) > 0 {
			w.call(ctx, http.MethodPost, base+"/findings", M{kFindingIDs: findings})
		}
		w.call(ctx, http.MethodPost, base+"/test", M{kTestResult: results[i%3], kEvidence: EdgeText(i+4, 2000)})
		w.call(ctx, http.MethodPut, base, M{kName: EdgeText(i+5, 200), modControlType: "identity", kStatus: statusActive, modReduction: 0.3})
	}
	return w.ok, nil
}

// --- business services and units --------------------------------------

func stepBusiness(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "business-services-units")
	assets := w.assetIDs(ctx, 4)
	deps := []string{"runs_on", modDependsOn, "stores_data_in", "authenticates_via", "monitors"}
	services := []M{
		{kName: "Seedfull minimal service"},
		{
			kName: EdgeText(4, 200), kDescription: MaxText(2000), kCriticality: modCritical, "compliance_scope": []string{"pci", modISO},
			"handles_pii": true, "handles_phi": false, "handles_financial": true, "availability_target": 99.95,
			"rpo_minutes": 15, "rto_minutes": 60, kOwnerName: EdgeText(2, 100), kOwnerEmail: Email("svc", 1),
		},
	}
	for _, b := range services {
		id := w.create(ctx, pathBizSvc, "business-services", b)
		if id == "" {
			continue
		}
		for i, a := range assets {
			w.call(ctx, http.MethodPost, pathBizSvc+"/"+id+"/assets", M{kAssetID: a, "dependency_type": deps[i%len(deps)]})
		}
		w.call(ctx, http.MethodPut, pathBizSvc+"/"+id, M{kName: EdgeText(6, 200), kCriticality: critHigh})
	}
	var parent string
	units := []M{
		{kName: "Seedfull minimal unit"},
		{
			kName: EdgeText(1, 200), kDescription: MaxText(1000), kOwnerName: EdgeText(0, 100), kOwnerEmail: Email("bu", 1),
			kCriticality: critHigh, "risk_tolerance": critLow, kTags: []string{seedWord, EdgeText(5, 50)},
		},
	}
	for i, b := range units {
		if i == 1 && parent != "" {
			b["parent_id"] = parent
		}
		id := w.create(ctx, pathBizUnit, "business-units", b)
		if id == "" {
			continue
		}
		if i == 0 {
			parent = id
		}
		for _, a := range assets {
			w.call(ctx, http.MethodPost, pathBizUnit+"/"+id+"/assets", M{kAssetID: a})
		}
		w.call(ctx, http.MethodPut, pathBizUnit+"/"+id, M{kName: EdgeText(7, 200), kCriticality: critMedium})
	}
	return w.ok, nil
}

// --- attacker profiles -------------------------------------------------

func stepAttackerProfiles(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "attacker-profiles")
	bodies := []M{
		{kName: "Seedfull minimal attacker", modProfileType: "external_unauth"},
		{
			kName: EdgeText(4, 200), modProfileType: "malicious_insider", kDescription: MaxText(2000), "assumptions": MaxText(2000),
			"capabilities": M{"skill": critHigh, "resources": critMedium, modNotes: EdgeText(3, 300)}, "is_default": false,
		},
		{kName: EdgeText(5, 200), modProfileType: "custom", kDescription: EdgeText(1, 2000)},
		{kName: EdgeText(2, 200), modProfileType: "supplier_compromise"},
		{kName: "Seedfull stolen credentials", modProfileType: "external_stolen_creds"},
	}
	for i, b := range bodies {
		id := w.create(ctx, "/attacker-profiles", "attacker-profiles", b)
		if id != "" && i == 1 {
			w.call(ctx, http.MethodPut, "/attacker-profiles/"+id, M{kName: EdgeText(6, 200), modProfileType: "malicious_insider", kDescription: EdgeText(7, 2000)})
		}
	}
	return w.ok, nil
}

// --- CTEM cycles -------------------------------------------------------

func stepCTEMCycles(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "ctem-cycles")
	profiles := s.idsOf("attacker-profiles")
	if len(profiles) == 0 {
		profiles = w.listIDs(ctx, "/attacker-profiles", "id")
	}
	bodies := []M{
		{kName: "Seedfull minimal cycle", kStartDate: dateStart, kEndDate: dateEnd},
		{
			kName: EdgeText(4, 200), kDescription: MaxText(2000), kStartDate: dateStart, kEndDate: dateEnd,
			"charter": M{
				"business_priorities": []string{EdgeText(0, 200)}, "risk_appetite": critMedium, "in_scope_services": []string{"seedfull-portal"},
				"objectives": []string{EdgeText(2, 300)}, "threat_scenarios": []string{EdgeText(3, 300)},
				"exclusions":       []M{{"item": "legacy.example.net", modReason: EdgeText(1, 200)}},
				"success_criteria": []M{{kName: "Risk drops", "metric": "risk_reduction_pct", "target": ">= 10"}},
				"escalation_path":  EdgeText(11, 200), "roles": M{"sponsor": EdgeText(0, 100), "operator": "Ops", "engineering_partner": "Eng"},
				"timeline": EdgeText(5, 200),
			},
		},
		{kName: EdgeText(9, 200), kStartDate: dateStart, kEndDate: dateEnd},
	}
	var ids []string
	for _, b := range bodies {
		if id := w.create(ctx, pathCycles, "ctem-cycles", b); id != "" {
			ids = append(ids, id)
		}
	}
	for i, id := range ids {
		base := pathCycles + "/" + id
		w.call(ctx, http.MethodPut, base, M{kName: EdgeText(i+6, 200), kDescription: EdgeText(i+7, 2000), kStartDate: dateStart, kEndDate: dateEnd})
		if len(profiles) > 0 {
			w.call(ctx, http.MethodPost, base+"/profiles", M{"profile_ids": firstN(profiles, 2)})
		}
	}
	if len(ids) > 0 && cycleStep(ctx, w, ids[0], "activate") {
		if cycleStep(ctx, w, ids[0], "start-review") {
			w.call(ctx, http.MethodPost, pathCycles+"/"+ids[0]+"/scope-refinement", M{"scope_refinement_notes": EdgeText(11, 2000)})
		}
	}
	if len(ids) > 1 {
		cycleStep(ctx, w, ids[1], "activate")
	}
	return w.ok, nil
}

func cycleStep(ctx context.Context, w *writer, id, action string) bool {
	_, ok := w.call(ctx, http.MethodPost, pathCycles+"/"+id+"/"+action, M{})
	return ok
}

// --- groups, scope rules, assignment rules ----------------------------

func stepGroupRules(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "groups-rules-assignment")
	for i, gt := range []string{"team", "department"} {
		w.create(ctx, pathGroups, collGroups, M{kName: fmt.Sprintf("Seedfull rules group %d", i), modSlug: fmt.Sprintf("seedfull-rules-%d", i), kDescription: EdgeText(i, 500), "group_type": gt})
	}
	groups := w.groupIDs(ctx)
	assets := w.assetIDs(ctx, 6)
	if len(groups) == 0 {
		return w.ok, fmt.Errorf("no group to attach rules to")
	}
	ownerships := []string{ownerPrimary, "secondary", modStakeholder, "informed"}
	for i, g := range firstN(groups, 2) {
		base := pathGroups + "/" + g
		if len(assets) > 0 {
			w.call(ctx, http.MethodPost, base+"/assets/bulk", M{kAssetIDs: assets, kOwnership: ownerships[i%4]})
		}
		rule := w.ruleBody(i)
		if m, ok := w.call(ctx, http.MethodPost, base+"/scope-rules", rule); ok {
			if rid := idOf(m); rid != "" {
				w.call(ctx, http.MethodPost, base+"/scope-rules/"+rid+"/preview", M{})
				rule[kName] = EdgeText(i+3, 200)
				w.call(ctx, http.MethodPut, base+"/scope-rules/"+rid, rule)
			}
		}
		w.call(ctx, http.MethodPost, base+"/scope-rules/reconcile", M{})
	}
	assignmentRules(ctx, w, groups)
	return w.ok, nil
}

func (w *writer) ruleBody(i int) M {
	if i == 0 {
		return M{kName: "Seedfull tag rule", "rule_type": "tag_match", "match_tags": []string{seedWord}}
	}
	return M{
		kName: EdgeText(i+4, 200), kDescription: MaxText(1000), "rule_type": "tag_match", "match_tags": []string{seedWord, modEdge},
		"match_logic": "all", kOwnership: modStakeholder, kPriority: 5,
	}
}

func assignmentRules(ctx context.Context, w *writer, groups []string) {
	bodies := []M{
		{kName: "Seedfull minimal assignment", "target_group_id": groups[0]},
		{
			kName: EdgeText(4, 200), kDescription: MaxText(1000), kPriority: 10, "target_group_id": nth(groups, 1),
			"conditions": M{"asset_type": []string{modDomain, "host"}, "finding_severity": []string{modCritical, critHigh}, "finding_source": []string{"scanner"}, "asset_tags": []string{seedWord}, "file_path_pattern": "src/**/*.go"},
			"options":    M{"notify_group": true, "set_finding_priority": critHigh},
		},
	}
	for _, b := range bodies {
		id := w.create(ctx, "/assignment-rules", "assignment-rules", b)
		if id == "" {
			continue
		}
		w.call(ctx, http.MethodPost, "/assignment-rules/"+id+"/test", M{})
		w.call(ctx, http.MethodPut, "/assignment-rules/"+id, M{kName: EdgeText(6, 200), "is_active": true})
	}
}

// --- indicators of compromise -----------------------------------------

func stepIOCs(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "iocs")
	findings := w.findingIDs(ctx, 2)
	items := []M{
		{kType: "ip", modValue: IPv4(3)},
		{kType: "ip", modValue: IPv6(4), modSource: modManual, modConfidence: 0},
		{kType: modDomain, modValue: "c2.seedfull.example.org", modSource: "threat_feed", modConfidence: 100},
		{kType: modURL, modValue: "https://dl.seedfull.example.net/payload?a=b&c=d", modSource: modManual, modConfidence: 50},
		{kType: "file_hash", modValue: strings.Repeat("ab", 32), modSource: modManual},
		{kType: "process_name", modValue: "seedfull-agent.exe", modSource: modManual},
		{kType: "user_agent", modValue: "SeedfullBot/1.0 (+https://example.com/bot) " + EdgeText(0, 40), modSource: modManual},
	}
	if len(findings) > 0 {
		items = append(items, M{kType: modDomain, modValue: "linked.seedfull.example.com", modSource: "scan_finding", "source_finding_id": findings[0], modConfidence: 75})
	}
	for _, b := range items {
		w.create(ctx, "/iocs", "iocs", b)
	}
	return w.ok, nil
}

// --- asset owners and relationships -----------------------------------

func stepAssetLinks(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "asset-owners-relationships")
	assets, users, groups := w.assetIDs(ctx, 8), w.memberIDs(ctx), w.groupIDs(ctx)
	types := []string{ownerPrimary, "secondary", modStakeholder, "informed"}
	for i, a := range firstN(assets, 4) {
		base := pathAssets + "/" + a + "/owners"
		if u := nth(users, i); u != "" {
			if m, ok := w.call(ctx, http.MethodPost, base, M{kUserID: u, kOwnership: types[i%4]}); ok {
				if oid := idOf(m); oid != "" {
					w.call(ctx, http.MethodPut, base+"/"+oid, M{kOwnership: types[(i+1)%4]})
				}
			}
		}
		if g := nth(groups, i); g != "" {
			w.call(ctx, http.MethodPost, base, M{"group_id": g, kOwnership: types[(i+2)%4]})
		}
		w.call(ctx, http.MethodPatch, pathAssets+"/"+a+"/crown-jewel", M{"crown_jewel": i%2 == 0})
	}
	w.relationships(ctx, w.assetIDs(ctx, 60))
	return w.ok, nil
}

// relationships creates two relationships of each type between assets whose
// types the API accepts; pairs it refuses are tried silently, since which
// pairs are valid is the API's own typing rule.
func (w *writer) relationships(ctx context.Context, assets []string) {
	relTypes := []string{"runs_on", modDependsOn, "contains", "exposes", "resolves_to", "peer_of", "sends_data_to", "monitors"}
	conf := []string{critHigh, critMedium, critLow}
	w.quiet = true
	defer func() { w.quiet = false }()
	for ti, rt := range relTypes {
		made, tries := 0, 0
		for a := 0; a < len(assets) && made < 2 && tries < 120; a++ {
			for b := 0; b < len(assets) && made < 2 && tries < 120; b++ {
				if a == b {
					continue
				}
				tries++
				body := M{kType: rt, "source_asset_id": assets[a], "target_asset_id": assets[b]}
				if made == 1 {
					body[kDescription] = EdgeText(ti, 1000)
					body[modConfidence] = conf[ti%3]
					body["discovery_method"] = modManual
					body["impact_weight"] = ti%10 + 1
					body["is_control_plane"] = true
					body[kTags] = []string{seedWord, Truncate(EdgeText(ti, 0), 30)}
				}
				m, ok := w.call(ctx, http.MethodPost, pathAssets+"/"+assets[a]+"/relationships", body)
				if !ok {
					continue
				}
				made++
				if rid := idOf(m); rid != "" && made == 1 {
					w.call(ctx, http.MethodPut, "/relationships/"+rid, M{kDescription: EdgeText(2, 1000), "impact_weight": 5, "mark_verified": true})
				}
			}
		}
	}
}

// --- control tests -----------------------------------------------------

func stepControlTests(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "control-tests")
	bodies := []M{
		{kName: "Seedfull minimal control test", modFramework: modISO},
		{
			kName: EdgeText(4, 200), kDescription: MaxText(2000), modFramework: modISO, "control_id": "A.8.8", "control_name": EdgeText(1, 200),
			"category": "vulnerability-management", "test_procedure": MaxText(2000), "expected_result": EdgeText(3, 1000),
			"risk_level": critHigh, kTags: []string{seedWord, EdgeText(5, 50)},
		},
		{kName: EdgeText(9, 200), modFramework: "nist-csf", "control_id": "PR.AC-1", "risk_level": critLow},
	}
	statuses := []string{"pass", "fail", "partial", "not_applicable"}
	for i, b := range bodies {
		id := w.create(ctx, "/control-tests", "control-tests", b)
		if id != "" {
			w.call(ctx, http.MethodPatch, "/control-tests/"+id+"/result", M{kStatus: statuses[i%4], "evidence": EdgeText(i+2, 2000), modNotes: MaxText(1000)})
		}
	}
	return w.ok, nil
}

// --- finding sub-routes -----------------------------------------------

func stepFindingSubroutes(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "finding-subroutes")
	ids := w.findingIDs(ctx, 8)
	for i, id := range ids {
		base := pathFindings + "/" + id
		w.call(ctx, http.MethodPost, base+"/evidence", M{kDescription: EdgeText(i, 2000), kType: modNote, modURL: "https://example.com/evidence/" + fmt.Sprint(i)})
		w.call(ctx, http.MethodPost, base+"/remediation/steps", M{"step": EdgeText(i+1, 1000)})
		w.call(ctx, http.MethodPatch, base+"/remediation", M{
			"preferred_fix": EdgeText(i+2, 2000), "alternative_fixes": []string{EdgeText(i+3, 500), MaxText(500)},
			"verification_method": EdgeText(i+4, 500), "success_criteria": MaxText(1000),
		})
		if i < 3 {
			w.call(ctx, http.MethodPost, base+"/approvals", M{"requested_status": modFalsePos, modClosure: "detection_error", "justification": EdgeText(i, 2000) + " " + MaxText(100)})
		}
	}
	if len(ids) > 0 {
		filter := M{"asset_ids": firstN(w.assetIDs(ctx, 3), 3)}
		w.call(ctx, http.MethodPost, pathFindings+"/actions/assign-to-owners", M{"filter": filter})
		w.call(ctx, http.MethodPost, pathFindings+"/actions/fix-applied", M{"filter": M{"cve_ids": []string{"CVE-2024-0001"}}, modNote: EdgeText(1, 5000), "reference": "https://example.com/change/1"})
		w.call(ctx, http.MethodPost, pathFindings+"/actions/verify", M{kFindingIDs: firstN(ids, 2), modNote: EdgeText(2, 5000)})
		w.call(ctx, http.MethodPost, pathFindings+"/actions/reject-fix", M{kFindingIDs: ids[len(ids)-1:], modReason: EdgeText(3, 5000)})
	}
	return w.ok, nil
}

// --- tenant settings ---------------------------------------------------

func stepTenantSettings(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "tenant-settings")
	base := "/tenants/" + s.O.TenantSlug + pathSettings
	w.call(ctx, http.MethodPatch, base+"general", M{modTimezone: modTZ, "language": "vi", "industry": EdgeText(0, 100), "website": "https://seedfull.example.com"})
	w.call(ctx, http.MethodPatch, base+"general", M{"language": "en", "industry": "Software"})
	w.call(ctx, http.MethodPatch, base+"branding", M{"primary_color": "#0A1628"})
	w.call(ctx, http.MethodPatch, base+"pentest", M{
		"campaign_types": []M{{modValue: "web", modLabel: "Web application"}, {modValue: "infra", modLabel: EdgeText(0, 60)}},
		"methodologies":  []M{{modValue: "ptes", modLabel: "PTES"}, {modValue: "custom", modLabel: EdgeText(1, 60)}},
		"ticket_max_tlp": "amber",
	})
	w.call(ctx, http.MethodPatch, base+"asset-identity", M{"stale_asset_days": 90, "max_ips_per_asset": 10})
	w.rewrite(ctx, http.MethodPatch, base+"risk-scoring")
	w.rewriteModules(ctx, base+"modules")
	return w.ok, nil
}

// rewrite reads a settings section and sends it back unchanged: a valid
// full-body PATCH.
func (w *writer) rewrite(ctx context.Context, method, path string) {
	var cur M
	if err := w.s.owner.Do(ctx, http.MethodGet, path, nil, &cur, true, nil); err != nil {
		return
	}
	if d, ok := cur["data"].(M); ok {
		cur = d
	}
	w.call(ctx, method, path, cur)
}

// rewriteModules sends the first module's current state back.
func (w *writer) rewriteModules(ctx context.Context, path string) {
	var cur M
	if err := w.s.owner.Do(ctx, http.MethodGet, path, nil, &cur, true, nil); err != nil {
		return
	}
	mods, _ := cur["modules"].([]any)
	if len(mods) == 0 {
		if d, ok := cur["data"].(M); ok {
			mods, _ = d["modules"].([]any)
		}
	}
	for _, x := range mods {
		m, ok := x.(M)
		if !ok {
			continue
		}
		id, _ := m["module_id"].(string)
		if id == "" {
			id, _ = m["id"].(string)
		}
		en, _ := m["is_enabled"].(bool)
		if id != "" {
			w.call(ctx, http.MethodPatch, path, M{"modules": []M{{"module_id": id, "is_enabled": en}}})
			return
		}
	}
}

// --- report schedules --------------------------------------------------

func stepReportSchedules(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "report-schedules")
	bodies := []M{
		{kName: "Seedfull minimal schedule", modReportType: "executive_summary", modFormat: "pdf", modCron: "0 8 * * 1", modTimezone: "UTC", modRecipients: []M{{kEmail: ownerEmail, kName: "Owner"}}},
		{
			kName: EdgeText(4, 200), modReportType: modRepFindings, modFormat: "xlsx", modCron: "30 6 1 * *", modTimezone: modTZ,
			modRecipients: []M{{kEmail: ownerEmail, kName: EdgeText(2, 100)}, {kEmail: people[0].Email, kName: EdgeText(0, 100)}},
			"options":     M{"include_closed": true, modNote: EdgeText(3, 200)},
		},
		{kName: EdgeText(9, 200), modReportType: "summary", modFormat: "html", modCron: "0 0 * * *", modTimezone: "UTC", modRecipients: []M{{kEmail: ownerEmail, kName: "Owner"}}},
	}
	for i, b := range bodies {
		id := w.create(ctx, "/reports/schedules", "reports/schedules", b)
		if id != "" {
			w.call(ctx, http.MethodPatch, "/reports/schedules/"+id+"/toggle", M{"active": i%2 == 0})
		}
	}
	return w.ok, nil
}

// --- relationship suggestions -----------------------------------------

func stepSuggestions(ctx context.Context, s *Seeder) (int, error) {
	w := newWriter(s, "relationship-suggestions")
	w.call(ctx, http.MethodPost, "/relationships/suggestions/generate", M{})
	ids := w.listIDs(ctx, "/relationships/suggestions?per_page=20", "id")
	if len(ids) > 0 {
		w.call(ctx, http.MethodPatch, "/relationships/suggestions/"+ids[0]+"/type", M{"relationship_type": modDependsOn})
		w.call(ctx, http.MethodPost, "/relationships/suggestions/"+ids[0]+"/approve", M{})
	}
	if len(ids) > 1 {
		w.call(ctx, http.MethodPost, "/relationships/suggestions/"+ids[1]+"/dismiss", M{})
	}
	if len(ids) > 3 {
		w.call(ctx, http.MethodPost, "/relationships/suggestions/approve-batch", M{"ids": ids[2:4]})
	}
	return w.ok, nil
}

// More literals shared by the module steps.
const (
	modDomain      = "domain"
	modFixApplied  = "fix_applied"
	modReduction   = "reduction_factor"
	modReason      = "reason"
	modSlug        = "slug"
	modStakeholder = "stakeholder"
	modManual      = "manual"
	modURL         = "url"
	modTimezone    = "timezone"
)

const (
	modValue      = "value"
	modInProgress = "in_progress"
	modSource     = "source"
	modFormat     = "format"
)

const (
	modInReview   = "in_review"
	modRecipients = "recipients"
)

const (
	modResolved   = "resolved"
	modReportType = "report_type"
)
