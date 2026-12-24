package routes

// A bulk dismiss reads its author's rights again before every 100 findings
// and before the request for approval of the rest. Each case takes something
// away inside the database when the 100th decision is saved.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// atHundredth runs the statement when the 100th decision of org is saved.
func (h *bulkDismissHarness) atHundredth(org, statement string) {
	h.t.Helper()
	fn := "bd_rights_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	ddl := testdb.OpenMigrator(h.t)
	for _, q := range []string{
		fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $f$
			BEGIN
				IF (SELECT COUNT(*) FROM finding_status_approvals WHERE tenant_id = NEW.tenant_id) = 100 THEN
					%s;
				END IF;
				RETURN NEW;
			END $f$`, fn, statement),
		fmt.Sprintf(`CREATE TRIGGER %s AFTER INSERT ON finding_status_approvals FOR EACH ROW
			WHEN (NEW.tenant_id = '%s'::uuid) EXECUTE FUNCTION %s()`, fn, org, fn),
	} {
		if _, err := ddl.ExecContext(context.Background(), q); err != nil {
			h.t.Fatal(err)
		}
	}
	h.t.Cleanup(func() {
		_, _ = ddl.ExecContext(context.Background(), fmt.Sprintf(`DROP TRIGGER IF EXISTS %s ON finding_status_approvals`, fn))
		_, _ = ddl.ExecContext(context.Background(), fmt.Sprintf(`DROP FUNCTION IF EXISTS %s()`, fn))
	})
}

func TestBulkDismissRights_LostAccessStops_DB(t *testing.T) {
	for _, tc := range []struct {
		name string
		loss func(org, user, assetB string) string
		// what happens to the 50 other findings of asset A, the 25 of asset
		// B and the 2 that need a second person
		restA, restB, serious string
	}{
		{"unchanged", func(_, _, _ string) string { return `PERFORM 1` }, "", "", "grouped"},
		{"membership disabled", func(org, user, _ string) string {
			return fmt.Sprintf(`UPDATE tenant_members SET status = 'suspended' WHERE tenant_id = '%s' AND user_id = '%s'`, org, user)
		}, "access_lost", "access_lost", "access_lost"},
		{"write taken away", func(org, _, _ string) string {
			return fmt.Sprintf(`DELETE FROM role_permissions WHERE permission_id = '%s' AND role_id IN (SELECT id FROM roles WHERE tenant_id = '%s')`,
				permission.FindingsWrite, org)
		}, "access_lost", "access_lost", "access_lost"},
		// Without the right to approve nothing more is decided alone; a
		// request for approval needs only the right to ask.
		{"approve taken away", func(org, _, _ string) string {
			return fmt.Sprintf(`DELETE FROM role_permissions WHERE permission_id = '%s' AND role_id IN (SELECT id FROM roles WHERE tenant_id = '%s')`,
				permission.FindingsApprove, org)
		}, "access_lost", "access_lost", "grouped"},
		{"asset B taken away", func(_, user, assetB string) string {
			return fmt.Sprintf(`DELETE FROM user_accessible_assets WHERE user_id = '%s' AND asset_id = '%s'`, user, assetB)
		}, "", "not_found", "grouped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newBulkDismissHarness(t)
			org := h.org()
			setFPLevel(h.findingApprovalHarness, org, `{"fp_approval":"high_and_above"}`)
			h.member(org, "owner")
			author := h.member(org, "member")
			h.customRoleMember(author, org, permission.FindingsRead, permission.FindingsWrite, permission.FindingsBulkUpdate, permission.FindingsApprove)
			h.mintToken(&author, org)
			firstA, assetA := h.onAsset(org, "low")
			firstB, assetB := h.onAsset(org, "low")
			for _, a := range []string{assetA, assetB} {
				h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, author.id, org, a)
			}
			// 150 low ones of A, then 25 low ones of B, then 2 critical of A.
			low := append([]string{firstA}, h.findings(org, "low", 149)...)
			restB := append([]string{firstB}, h.findings(org, "low", 24)...)
			serious := h.findings(org, "critical", 2)
			for _, id := range append(append([]string{}, low...), serious...) {
				h.exec(`UPDATE findings SET asset_id = $2 WHERE id = $1`, id, assetA)
			}
			for _, id := range restB {
				h.exec(`UPDATE findings SET asset_id = $2 WHERE id = $1`, id, assetB)
			}
			h.atHundredth(org, tc.loss(org, author.id, assetB))

			all := append(append(append([]string{}, low...), restB...), serious...)
			out := h.call(author, "", dismissBody(all, map[string]any{"note": "checked by hand"}), http.StatusOK)

			decided, skipped := idSet(out.Decided), skipReasons(out)
			check := func(what string, ids []string, reason string) {
				t.Helper()
				for _, id := range ids {
					want := "false_positive"
					if reason != "" {
						want = "confirmed"
					}
					if got := findingStatusOf(h.findingApprovalHarness, id); got != want || decided[id] != (reason == "") {
						t.Fatalf("%s: a finding is %s, decided %v; want %s", what, got, decided[id], want)
					}
					if reason != "grouped" && skipped[id] != reason {
						t.Fatalf("%s: skipped as %q, want %q", what, skipped[id], reason)
					}
				}
			}
			check("the first 100", low[:100], "")
			check("the rest of A", low[100:], tc.restA)
			check("asset B", restB, tc.restB)
			check("those for a second person", serious, tc.serious)
			group, wantGroup := 0, 0
			if out.Grouped != nil {
				group = out.Grouped.Count
			}
			if tc.serious == "grouped" {
				wantGroup = 2
			}
			if group != wantGroup || out.Counts.Decided != len(out.Decided) || out.Counts.Decided+out.Counts.Skipped+group != len(all) {
				t.Errorf("group of %d, counts %+v; want a group of %d and %d in all", group, out.Counts, wantGroup, len(all))
			}
			if n := h.countRows(`SELECT COUNT(*) FROM approval_batches WHERE tenant_id = $1`, org); n != wantGroup/2 {
				t.Errorf("%d approval groups, want %d", n, wantGroup/2)
			}
		})
	}
}
