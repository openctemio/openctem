package routes

import (
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// What an old finding can lack: its sightings are kept for 90 days, and a row
// can have no type. $1 is the tenant, $2 the rule id.
var oldFinding = map[string]string{
	"no sighting left": `DELETE FROM finding_ingest_actions a USING findings f
		WHERE a.finding_id = f.id AND f.tenant_id = $1::uuid AND f.rule_id = $2`,
	"no type": `UPDATE findings SET finding_type = NULL WHERE tenant_id = $1::uuid AND rule_id = $2`,
}

func (ih *importHarness) makeOld(t *testing.T, how, rule string) {
	t.Helper()
	res, err := ih.db.ExecContext(t.Context(), oldFinding[how], ih.tenantID, rule)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("%s: %d rows of %s changed, want 1", how, n, rule)
	}
}

// A finding nobody can say who saw last stays open and is counted as kept;
// the rest of the file still closes.
func TestImportOldFinding_FileStillClosesTheRest_DB(t *testing.T) {
	const ip = "192.0.2.87"
	for how := range oldFinding {
		t.Run(how, func(t *testing.T) {
			ih := newImportHarness(t, ingest.SourceResolveDryRun)
			ih.nsUpload(t, "", true, nessusFile(false, nsPlugins, nsHost{ip: ip, end: nsT1, credentialed: true, items: []nsItem{nsNet1, nsNet2, nsNet3}}))
			ih.makeOld(t, how, "7003")
			r := ih.nsUpload(t, "", true, nessusFile(false, nsPlugins, nsHost{ip: ip, end: nsT2, credentialed: true, items: []nsItem{nsNet1}}))
			wantClosing(t, r, 2, map[string]int{"not_in_scan": 1}, map[string]int{"guard": 1})
			if r.Coverage.Note != "resolved" {
				t.Errorf("note = %q", r.Coverage.Note)
			}
			if s := ih.nsFinding(t, ih.tenantID, ip, "7002"); s.status != "resolved" {
				t.Errorf("7002 is %s, want resolved", s.status)
			}
			if s := ih.nsFinding(t, ih.tenantID, ip, "7003"); s.status != "new" {
				t.Errorf("the old finding is %s, want new", s.status)
			}
		})
	}
}

func TestImportOldFinding_PassedCheckStillClosesTheRest_DB(t *testing.T) {
	const ip = "192.0.2.88"
	ih := newImportHarness(t, ingest.SourceResolveDryRun)
	ih.nsUpload(t, "", true, nessusFile(false, nsPlugins, nsHost{ip: ip, end: nsT1, credentialed: true, items: []nsItem{nsNet1, nsNet2, {result: "FAILED"}}}))
	ih.makeOld(t, "no sighting left", "0c1")
	r := ih.nsUpload(t, "", true, nessusFile(false, nsPlugins, nsHost{ip: ip, end: nsT2, credentialed: true, items: []nsItem{nsNet1, {result: "PASSED"}}}))
	wantClosing(t, r, 2, map[string]int{"not_in_scan": 1}, map[string]int{"guard": 1})
	if s := ih.nsFinding(t, ih.tenantID, ip, "0c1"); s.status != "new" {
		t.Errorf("the old failure is %s, want new", s.status)
	}
}

// The same with declared coverage: the receipt counts the old one as untouched.
func TestImportOldFinding_DeclaredCoverageStillClosesTheRest_DB(t *testing.T) {
	perms := append(nsPerms(true), permission.FindingsStatus.String(), permission.FindingsBulkUpdate.String())
	third := strings.NewReplacer("1002", "1003", "443", "8443").Replace(declaredFinding2)
	three := strings.Replace(receiptDeclaredFull, declaredFinding2, declaredFinding2+","+third, 1)
	for how := range oldFinding {
		t.Run(how, func(t *testing.T) {
			ih := newImportHarness(t, ingest.SourceResolveDryRun)
			pdb := &postgres.DB{DB: ih.db}
			ih.h.SetReceiptStores(postgres.NewIngestReceiptRepository(pdb), postgres.NewIdempotencyKeyRepository(pdb))
			if rec, _ := ih.uploadAs(t, "", perms, three); rec.Code != http.StatusAccepted {
				t.Fatalf("baseline %d %s", rec.Code, rec.Body.String())
			}
			ih.makeOld(t, how, "1003")
			var assetID, got string
			if err := ih.db.QueryRowContext(t.Context(), `SELECT asset_id::text FROM findings WHERE tenant_id = $1 LIMIT 1`, ih.tenantID).Scan(&assetID); err != nil {
				t.Fatal(err)
			}
			rec, resp := ih.uploadAs(t, "?coverage=full&asset_id="+assetID, perms, receiptDeclaredSubset)
			if rec.Code != http.StatusAccepted || resp.Receipt == nil {
				t.Fatalf("upload %d %s", rec.Code, rec.Body.String())
			}
			if r := resp.Receipt; r.Coverage.Note != "resolved" || r.Counts.Closed != 1 || r.Counts.Untouched == nil || *r.Counts.Untouched != 1 {
				t.Errorf("receipt: coverage %+v, counts %+v", r.Coverage, r.Counts)
			}
			if err := ih.db.QueryRowContext(t.Context(), `SELECT string_agg(rule_id || ' ' || status, ', ' ORDER BY rule_id) FROM findings WHERE tenant_id = $1`, ih.tenantID).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != "1001 new, 1002 resolved, 1003 new" {
				t.Errorf("findings: %s", got)
			}
		})
	}
}
