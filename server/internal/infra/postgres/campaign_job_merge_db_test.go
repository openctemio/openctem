package postgres

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A job's "found in" link follows the finding that stays when two findings are
// merged, and a job that already links both keeps one link.
func TestFindingMerge_CampaignJobLinksFollow_DB(t *testing.T) {
	r := newAssignmentRig(t)
	survivor, loser := r.finding(), r.finding()
	r.create(survivor)
	r.create(loser)

	campaign, onlyLoser, both := shared.NewID(), shared.NewID(), shared.NewID()
	r.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name, status, type) VALUES ($1, $2, 'merge', 'in_progress', 'pentest')`,
		campaign.String(), r.tenant.String())
	link := `INSERT INTO campaign_work_item_findings (tenant_id, work_item_id, finding_id) VALUES ($1, $2, $3)`
	for _, job := range []shared.ID{onlyLoser, both} {
		r.exec(`INSERT INTO campaign_work_items (id, tenant_id, pentest_campaign_id, title) VALUES ($1, $2, $3, 'job')`,
			job.String(), r.tenant.String(), campaign.String())
		r.exec(link, r.tenant.String(), job.String(), loser.ID().String())
	}
	r.exec(link, r.tenant.String(), both.String(), survivor.ID().String())

	tx, err := r.db.BeginTx(r.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := mergeFindingInto(r.ctx, tx, r.tenant.String(), survivor.ID().String(), loser.ID().String(), causeAssetMerge); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	for name, job := range map[string]shared.ID{"only the merged finding": onlyLoser, "both findings": both} {
		var links, kept int
		if err := r.db.QueryRowContext(r.ctx, `SELECT count(*), count(*) FILTER (WHERE finding_id = $3)
			FROM campaign_work_item_findings WHERE tenant_id = $1 AND work_item_id = $2`,
			r.tenant.String(), job.String(), survivor.ID().String()).Scan(&links, &kept); err != nil {
			t.Fatal(err)
		}
		if links != 1 || kept != 1 {
			t.Errorf("job linking %s: %d links, %d to the finding that stays; want 1 and 1", name, links, kept)
		}
	}
}
