package integration

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// A finding several tools report closes by absence only after each of them
// stopped reporting it (docs/specs/closing-with-several-tools.md).

const (
	sharedRule = "CVE-2021-23337" // lodashFinding
	seenLive   = "live"
	seenGone   = "not_seen"
)

// scanBranch is fullScan under a scan profile and of a named branch.
func (c *crossToolRig) scanBranch(t *testing.T, tool, profile, branch string, fs ...ctis.Finding) {
	t.Helper()
	for i := range fs {
		fs[i].AssetRef = "repo"
	}
	rep := &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: tool},
		Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC(), CoverageType: "full",
			Branch: &ctis.BranchInfo{Name: branch, IsDefaultBranch: branch == "main", RepositoryURL: "https://" + c.tn.repo}},
		Assets:   []ctis.Asset{{ID: "repo", Type: ctis.AssetTypeRepository, Value: c.tn.repo}},
		Findings: fs}
	cmd := c.r.runCommand(c.tn, tool, profile, "completed", 0)
	if st := c.r.sendWhole(c.tn, c.r.openAs(c.tn, shared.NewID().String(), "worker", &cmd, rep), rep); st.State != protov2.StateCompleted || st.Rejected.Findings != 0 {
		t.Fatalf("scan %s: %+v", tool, st)
	}
}

// want checks the shared finding: closed or not, and what each tool's record
// says ("trivy", seenLive, "grype", seenGone, ...).
func (c *crossToolRig) want(t *testing.T, step string, closed bool, tools ...string) {
	t.Helper()
	if got := c.status(t, sharedRule); (got == "resolved") != closed {
		t.Fatalf("%s: status %q, want closed %v", step, got, closed)
	}
	for i := 0; i < len(tools); i += 2 {
		if got := c.record(t, c.tn.tenant, tools[i]); got != tools[i+1] {
			t.Fatalf("%s: the record of %s is %s, want %s", step, tools[i], got, tools[i+1])
		}
	}
}

func (c *crossToolRig) record(t *testing.T, tenant shared.ID, tool string) (state string) {
	t.Helper()
	if err := c.r.db.QueryRowContext(context.Background(), `SELECT COALESCE(r.stale_reason, 'live') FROM finding_source_records r
		JOIN findings f ON f.tenant_id = r.tenant_id AND f.id = r.finding_id
		WHERE r.tenant_id = $1 AND f.rule_id = $2 AND r.tool = $3`, tenant.String(), sharedRule, tool).Scan(&state); err != nil {
		t.Fatalf("record of %s: %v", tool, err)
	}
	return state
}

func reportedByBoth(t *testing.T) *crossToolRig {
	t.Helper()
	c := newCrossToolRig(t)
	c.fullScan(t, "trivy", lodashFinding(), anchorFinding())
	c.fullScan(t, "grype", lodashFinding(), anchorFinding())
	c.want(t, "both report it", false, "trivy", seenLive, "grype", seenLive)
	return c
}

func TestClosingSeveralTools_1_LastToolStopsFirstStillSeesIt(t *testing.T) {
	c := reportedByBoth(t)
	c.fullScan(t, "grype", anchorFinding())
	c.want(t, "grype stopped", false, "trivy", seenLive, "grype", seenGone)
}

func TestClosingSeveralTools_2_FirstToolStopsLastStillSeesIt(t *testing.T) {
	c := reportedByBoth(t)
	c.fullScan(t, "trivy", anchorFinding())
	c.want(t, "trivy stopped", false, "trivy", seenGone, "grype", seenLive)
}

func TestClosingSeveralTools_3_BothStopInEitherOrder(t *testing.T) {
	for _, order := range [][2]string{{"grype", "trivy"}, {"trivy", "grype"}} {
		t.Run(order[0]+" first", func(t *testing.T) {
			c := reportedByBoth(t)
			c.fullScan(t, order[0], anchorFinding())
			c.want(t, order[0]+" stopped", false)
			// The same tool again proves nothing more.
			c.fullScan(t, order[0], anchorFinding())
			c.want(t, order[0]+" stopped twice", false, order[1], seenLive)
			c.fullScan(t, order[1], anchorFinding())
			c.want(t, "both stopped", true, "trivy", seenGone, "grype", seenGone)
		})
	}
}

func TestClosingSeveralTools_4_AToolSeesItAgain(t *testing.T) {
	c := reportedByBoth(t)
	c.fullScan(t, "grype", anchorFinding())
	c.want(t, "grype stopped", false, "grype", seenGone)
	c.fullScan(t, "grype", lodashFinding(), anchorFinding())
	c.want(t, "grype reports it again", false, "grype", seenLive)
	c.fullScan(t, "trivy", anchorFinding())
	c.want(t, "trivy stopped", false, "trivy", seenGone, "grype", seenLive)
}

func TestClosingSeveralTools_5_OneTool(t *testing.T) {
	c := newCrossToolRig(t)
	c.fullScan(t, "trivy", lodashFinding(), anchorFinding())
	c.fullScan(t, "trivy", anchorFinding())
	c.want(t, "the only tool stopped", true, "trivy", seenGone)
}

func TestClosingSeveralTools_6_AnotherProfile(t *testing.T) {
	c := newCrossToolRig(t)
	deep, quick := c.r.scanProfile(c.tn, "deep"), c.r.scanProfile(c.tn, "quick")
	c.scanBranch(t, "trivy", deep, "main", lodashFinding(), anchorFinding())
	c.scanBranch(t, "grype", "", "main", lodashFinding(), anchorFinding())
	c.scanBranch(t, "trivy", quick, "main", anchorFinding())
	c.want(t, "trivy clean under another profile", false, "trivy", seenLive, "grype", seenLive)
	c.scanBranch(t, "trivy", deep, "main", anchorFinding())
	c.want(t, "trivy clean under its own profile", false, "trivy", seenGone, "grype", seenLive)
}

// A run that would close more than half of over a hundred findings is held.
func TestClosingSeveralTools_7_HeldForReview(t *testing.T) {
	c := newCrossToolRig(t)
	many := make([]ctis.Finding, 0, 121)
	for i := range 120 {
		f := anchorFinding()
		f.RuleID, f.Title = fmt.Sprintf("bulk-%03d", i), fmt.Sprintf("Bulk %03d", i)
		f.Location = &ctis.FindingLocation{Path: fmt.Sprintf("bulk%03d.go", i), StartLine: 1}
		many = append(many, f)
	}
	c.fullScan(t, "trivy", append(many, lodashFinding())...)
	c.fullScan(t, "grype", lodashFinding())
	c.fullScan(t, "trivy", anchorFinding())
	c.want(t, "trivy's run was held", false, "trivy", seenLive, "grype", seenLive)
}

func TestClosingSeveralTools_8_AnotherOrganization(t *testing.T) {
	c := reportedByBoth(t)
	other := &crossToolRig{r: c.r, tn: c.r.newTenant("trivy", "grype")}
	other.fullScan(t, "trivy", lodashFinding(), anchorFinding())
	other.fullScan(t, "grype", lodashFinding(), anchorFinding())
	c.fullScan(t, "trivy", anchorFinding())
	c.fullScan(t, "grype", anchorFinding())
	c.want(t, "both stopped here", true)
	other.want(t, "the other organization", false, "trivy", seenLive, "grype", seenLive)
}

func TestClosingSeveralTools_11_AnotherBranch(t *testing.T) {
	c := reportedByBoth(t)
	c.scanBranch(t, "trivy", "", "feature/x", anchorFinding())
	c.want(t, "trivy clean on a feature branch", false, "trivy", seenLive, "grype", seenLive)
}

// forgetRecords leaves the findings as they were before source records existed.
func (c *crossToolRig) forgetRecords(t *testing.T) {
	t.Helper()
	if _, err := c.r.db.ExecContext(context.Background(), `DELETE FROM finding_source_records WHERE tenant_id = $1`, c.tn.tenant.String()); err != nil {
		t.Fatal(err)
	}
}

func TestClosingSeveralTools_14_OlderThanTheRecords(t *testing.T) {
	c := newCrossToolRig(t)
	other := &crossToolRig{r: c.r, tn: c.r.newTenant("trivy", "grype")}
	for _, r := range []*crossToolRig{c, other} {
		r.fullScan(t, "trivy", lodashFinding(), anchorFinding())
		r.forgetRecords(t)
	}
	c.fullScan(t, "grype", lodashFinding(), anchorFinding())
	c.want(t, "grype reports it", false, "trivy", seenLive, "grype", seenLive)
	c.fullScan(t, "grype", anchorFinding())
	c.want(t, "grype stopped", false, "trivy", seenLive, "grype", seenGone)
	c.fullScan(t, "trivy", anchorFinding())
	c.want(t, "both stopped", true, "trivy", seenGone)
	var n int
	if err := c.r.db.QueryRowContext(context.Background(), `SELECT count(*) FROM finding_source_records WHERE tenant_id = $1`,
		other.tn.tenant.String()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("records of the other organization = %d, %v", n, err)
	}
}

func TestClosingSeveralTools_15_ClosedBeforeTheOtherToolSawIt(t *testing.T) {
	c := newCrossToolRig(t)
	c.fullScan(t, "trivy", lodashFinding(), anchorFinding())
	c.fullScan(t, "trivy", anchorFinding())
	c.want(t, "trivy stopped", true)
	c.forgetRecords(t)
	c.fullScan(t, "grype", lodashFinding(), anchorFinding())
	c.want(t, "grype reports it", false, "grype", seenLive)
	c.fullScan(t, "grype", anchorFinding())
	c.want(t, "grype stopped", true, "grype", seenGone)
}
