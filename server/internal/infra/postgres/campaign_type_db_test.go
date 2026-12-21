package postgres

// Campaign types: a campaign stored without a type reads as the kind's
// default (pentest, fix), a set type round-trips, and the database refuses a
// key of the wrong shape.

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/pentest"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestCampaignType_RoundTrip_DB(t *testing.T) {
	db := openAccessDB(t)
	ctx := context.Background()
	tenant := shared.NewID()
	mustExec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1,$2,$2)`, tenant.String(), "ctype-"+tenant.String())
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM pentest_campaigns WHERE tenant_id=$1`, tenant.String())
		_, _ = db.ExecContext(ctx, `DELETE FROM remediation_campaigns WHERE tenant_id=$1`, tenant.String())
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id=$1`, tenant.String())
	})

	// A row written without the column (older code) gets the kind default.
	legacy := shared.NewID()
	mustExec(t, db, `INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1,$2,'legacy')`, legacy.String(), tenant.String())
	prepo := NewPentestCampaignRepository(&DB{DB: db})
	got, err := prepo.GetByID(ctx, tenant, legacy)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type() != "pentest" {
		t.Fatalf("legacy pentest campaign type = %q", got.Type())
	}

	c, _ := pentest.NewCampaign(tenant, "red team")
	if err := c.SetType("red_team"); err != nil {
		t.Fatal(err)
	}
	if err := prepo.Create(ctx, c); err != nil {
		t.Fatal(err)
	}
	if got, err = prepo.GetByID(ctx, tenant, c.ID()); err != nil || got.Type() != "red_team" {
		t.Fatalf("red_team round trip: %v %q", err, got.Type())
	}

	rrepo := NewRemediationCampaignRepository(&DB{DB: db})
	rc, _ := remediation.NewCampaign(tenant, "emergency", remediation.CampaignPriorityCritical)
	if err := rc.SetType("emergency"); err != nil {
		t.Fatal(err)
	}
	if err := rrepo.Create(ctx, rc); err != nil {
		t.Fatal(err)
	}
	rgot, err := rrepo.GetByID(ctx, tenant, rc.ID())
	if err != nil || rgot.Type() != "emergency" {
		t.Fatalf("emergency round trip: %v", err)
	}
	legacyFix := shared.NewID()
	mustExec(t, db, `INSERT INTO remediation_campaigns (id, tenant_id, name) VALUES ($1,$2,'legacy')`, legacyFix.String(), tenant.String())
	if rgot, err = rrepo.GetByID(ctx, tenant, legacyFix); err != nil || rgot.Type() != "fix" {
		t.Fatalf("legacy fix campaign: %v", err)
	}

	for _, q := range []string{
		`UPDATE pentest_campaigns SET type = 'Red Team' WHERE id = $1`,
		`UPDATE pentest_campaigns SET type = '' WHERE id = $1`,
	} {
		if _, err := db.ExecContext(ctx, q, c.ID().String()); err == nil {
			t.Errorf("%s: want a CHECK violation", q)
		}
	}
	if _, err := db.ExecContext(ctx, `UPDATE remediation_campaigns SET type = 'x-y' WHERE id = $1`, rc.ID().String()); err == nil {
		t.Error("remediation type shape not checked")
	}
}
