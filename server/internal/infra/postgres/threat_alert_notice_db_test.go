package postgres

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	threatalertapp "github.com/openctemio/openctem/server/internal/app/threatalert"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// tenantNotices keeps the console notices of one organization by reader.
type tenantNotices struct {
	tenant shared.ID
	got    map[shared.ID][]notificationdom.NotificationParams
}

func (n *tenantNotices) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	if p.TenantID == n.tenant {
		n.got[*p.AudienceID] = append(n.got[*p.AudienceID], p)
	}
	return nil
}

// Console notices to administrators, with the scope the server resolves for
// each: an administrator outside a private program is told only of what is
// urgent on the hosts they see, with the counts of those; an administrator in
// the program and the owner are told of everything.
func TestThreatNoticesByAdministrator_DB(t *testing.T) {
	fx := seedPrivateProgram(t)
	ctx, repo := context.Background(), NewThreatAlertRepository(fx.pdb)
	outside, inside, owner := fx.admin, fx.member, fx.owner
	mustExec(t, fx.db, `INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, '00000000-0000-0000-0000-000000000002')`,
		inside.String(), fx.tenant.String())
	// Every organization counts as baselined and has no digest due.
	mustExec(t, fx.db, `INSERT INTO threat_alert_tenant_state (tenant_id, baseline_at)
		SELECT id, now() FROM tenants FOR KEY SHARE ON CONFLICT DO NOTHING`)

	now := time.Now().UTC()
	clock := time.Date(now.Year(), now.Month(), now.Day(), 12, 0, 0, 0, time.UTC)
	view := &viewFixture{t: t, db: fx.pdb, repo: repo, tenant: fx.tenant}
	alert := func(vuln string, products map[string]shared.ID) {
		t.Helper()
		var assets []viewAsset
		for product := range products {
			assets = append(assets, viewAsset{kind: threatalert.MatchConfirmed, internet: true, crit: "critical", product: product})
		}
		level, b := view.expected(kevCritical, assets)
		if level != threatalert.LevelImmediate {
			t.Fatalf("%s is %s: the test proves nothing", vuln, level)
		}
		parts, _ := json.Marshal(b)
		id := shared.NewID().String()
		mustExec(t, fx.db, `INSERT INTO threat_alerts (id, tenant_id, vuln_id, title, severity, level, tier, ets, ets_breakdown, in_kev, state,
				confirmed_assets, internet_facing_assets, planned_at)
			VALUES ($1, $2, $3, $4, 'critical', 'immediate', 'confirmed', $5, $6, true, 'new', $7, $7, $8)`,
			id, fx.tenant.String(), vuln, vuln+" Everything", b.Total, string(parts), len(assets), clock)
		for product, asset := range products {
			mustExec(t, fx.db, `INSERT INTO threat_alert_assets (tenant_id, alert_id, asset_id, match_kind, internet_facing, criticality, product)
				VALUES ($1, $2, $3, 'confirmed', true, 'critical', $4)`, fx.tenant.String(), id, asset.String(), product)
		}
	}
	const only, both = "CVE-2094-00001", "CVE-2094-00002"
	alert(only, map[string]shared.ID{"Hidden": fx.hidden})
	alert(both, map[string]shared.ID{"Hidden": fx.hidden, "Shown": fx.own})

	scopes := datascope.New(NewDataScopeRepository(fx.pdb), nil, nil)
	members := NewTenantRepository(fx.pdb)
	scopes.SetAdminLookup(datascope.MembershipAdminLookup(members))
	scopes.SetOwnerLookup(datascope.MembershipOwnerLookup(members))
	for name, id := range map[string]shared.ID{"inside": inside, "owner": owner} {
		if s, err := scopes.ForUser(ctx, fx.tenant, id); err != nil || s != nil {
			t.Fatalf("%s: scope %+v (%v), want none", name, s, err)
		}
	}
	if s, err := scopes.ForUser(ctx, fx.tenant, outside); err != nil || s == nil || !s.Unrestricted {
		t.Fatalf("outside: scope %+v (%v), want all but the program's assets", s, err)
	}

	planner := threatalertapp.NewPlanner(repo, members, logger.NewNop())
	threatalertapp.SetClockForTest(planner, func() time.Time { return clock })
	run := func() *tenantNotices {
		t.Helper()
		n := &tenantNotices{tenant: fx.tenant, got: map[shared.ID][]notificationdom.NotificationParams{}}
		planner.SetSinks(&recordingOutbox{}, n, NewMemberLifecycleRepository(fx.pdb), scopes, nil, "https://console.example.com")
		if _, err := planner.Run(ctx, time.Minute); err != nil {
			t.Fatal(err)
		}
		return n
	}
	hosts := func(p notificationdom.NotificationParams) any {
		t.Helper()
		m, ok := p.Message.Params["hosts"].(*notificationdom.Message)
		if !ok {
			t.Fatalf("no host counts in %+v", p.Message)
		}
		return m.Params["total"]
	}

	urgent := run()
	for name, id := range map[string]shared.ID{"inside": inside, "owner": owner} {
		got := map[string]any{}
		for _, p := range urgent.got[id] {
			got[p.Title] = hosts(p)
		}
		if len(got) != 2 || got["[Urgent] "+only+" Everything"] != 1 || got["[Urgent] "+both+" Everything"] != 2 {
			t.Errorf("%s: urgent notices %v", name, got)
		}
	}
	if got := urgent.got[outside]; len(got) != 1 || got[0].Title != "[Urgent] "+threatalert.Title(both, "Shown") || hosts(got[0]) != 1 {
		t.Errorf("outside: urgent notices %+v, want one with the host they see", got)
	}

	digest := func(want map[shared.ID]int) {
		t.Helper()
		mustExec(t, fx.db, `UPDATE threat_alerts SET digest_pending = true WHERE tenant_id = $1`, fx.tenant.String())
		mustExec(t, fx.db, `UPDATE threat_alert_tenant_state SET last_digest_on = NULL WHERE tenant_id = $1`, fx.tenant.String())
		n := run()
		for id, count := range want {
			got := n.got[id]
			if count == 0 {
				if len(got) != 0 {
					t.Errorf("a digest notice with nothing in scope: %+v", got)
				}
				continue
			}
			if len(got) != 1 || got[0].Message.Params["urgent"] != count {
				t.Errorf("digest notices %+v, want one with %d urgent", got, count)
				continue
			}
			if id == outside && (strings.Contains(got[0].Body, only) || !strings.Contains(got[0].Body, "1 host confirmed")) {
				t.Errorf("outside: digest %q", got[0].Body)
			}
		}
	}
	digest(map[shared.ID]int{inside: 2, owner: 2, outside: 1})
	// Only the program's host is left.
	mustExec(t, fx.db, `UPDATE threat_alerts SET state = 'not_affected', digest_pending = false WHERE tenant_id = $1 AND vuln_id = $2`,
		fx.tenant.String(), both)
	digest(map[shared.ID]int{inside: 1, owner: 1, outside: 0})
}
