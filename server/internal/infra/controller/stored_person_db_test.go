package controller

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/assetselection"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	selection "github.com/openctemio/openctem/server/pkg/domain/assetselection"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Background work done as a stored person (a report's creator, the editor of
// an asset group's rule, a scan's owner) stops when that person may no longer act: every way
// to lose access, for an administrator and for a member, with the wiring
// production has.
func TestStoredPerson_ActsOnlyWhileTheyMay_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		testdb.Skipf(t, "DATABASE_URL not set; skipping stored person DB test")
	}
	raw, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	db, log := &postgres.DB{DB: raw}, logger.NewNop()
	exec := func(t *testing.T, q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(context.Background(), q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	tenants := postgres.NewTenantRepository(db)
	scope := datascope.New(postgres.NewDataScopeRepository(db), nil, log)
	scope.SetAdminLookup(datascope.MembershipAdminLookup(tenants))
	scope.SetOwnerLookup(datascope.MembershipOwnerLookup(tenants))
	groups := postgres.NewAssetGroupRepository(db)
	rules := asset.NewAssetGroupService(groups, log)
	rules.SetDataScope(scope)
	rules.SetRuleStore(groups, postgres.NewAssetRepository(db))

	selections := assetselection.NewService(postgres.NewAssetRepository(db), scope)
	everything, err := assetlist.ParseSelection([]byte(`{"v":1,"filter":{"field":"criticality","op":"in","value":["high"]}}`), selection.PurposeScan)
	if err != nil {
		t.Fatal(err)
	}

	// Each lost state is reached the way the product stores it.
	lost := map[string][]string{
		"active":              nil,
		"account deactivated": {`UPDATE users SET status = 'suspended' WHERE id = $1`},
		"membership expired":  {`UPDATE tenant_members SET expires_at = now() - interval '1 second' WHERE user_id = $1`},
		"suspended":           {`UPDATE tenant_members SET status = 'suspended', suspended_at = now() WHERE user_id = $1`},
		"left":                {`UPDATE tenant_members SET status = 'offboarded', offboarded_at = now() WHERE user_id = $1`},
		"lost every role":     {`DELETE FROM user_roles WHERE user_id = $1`},
	}
	for _, role := range []string{"admin", "member"} {
		for state, steps := range lost {
			t.Run(role+": "+state, func(t *testing.T) {
				tid, uid := shared.NewID(), shared.NewID()
				exec(t, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'Acme', $2)`, tid.String(), "sp-"+tid.String())
				exec(t, `INSERT INTO users (id, email, name) VALUES ($1, $2, 'P')`, uid.String(), uid.String()+"@example.com")
				t.Cleanup(func() {
					exec(t, `DELETE FROM tenants WHERE id = $1`, tid.String())
					exec(t, `DELETE FROM users WHERE id = $1`, uid.String())
				})
				exec(t, `INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, $3)`, uid.String(), tid.String(), role)
				aid, gid := shared.NewID(), shared.NewID()
				exec(t, `INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, 'www.example.com', 'domain', 'public', 'high')`, aid.String(), tid.String())
				exec(t, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, uid.String(), tid.String(), aid.String())
				exec(t, `INSERT INTO asset_groups (id, tenant_id, name, rule, rule_editor_id, rule_status) VALUES ($1, $2, 'g', '{"v":1,"domains":[{"name":"*.example.com"}]}', $3, 'idle')`, gid.String(), tid.String(), uid.String())
				exec(t, `INSERT INTO report_schedules (id, tenant_id, name, report_type, format, recipients, delivery_channel, cron_expression, timezone, is_active, next_run_at, created_by, created_at, updated_at)
					VALUES ($1, $2, 'weekly', 'executive_summary', 'html', '[{"email":"secops@example.com","name":"S"}]', 'email', '0 8 * * 1', 'UTC', true, now() - interval '1 minute', $3, now(), now())`,
					shared.NewID().String(), tid.String(), uid.String())
				for _, q := range steps {
					exec(t, q, uid.String())
				}
				may := state == "active"

				if _, err := scope.ForUser(t.Context(), tid, uid); (err == nil) != may {
					t.Errorf("data scope = %v, may act %v", err, may)
				} else if !may && !errors.Is(err, datascope.ErrInactivePrincipal) {
					t.Errorf("data scope refused with %v, want ErrInactivePrincipal", err)
				}

				// Naming a person or mailing them is about the membership, not a role.
				named := may || state == "lost every role"
				email := uid.String() + "@example.com"
				if to, err := tenants.AllowedRecipients(t.Context(), tid, []string{email}); err != nil || to[email] != named {
					t.Errorf("report recipient: %v, %v, want %v", to[email], err, named)
				}
				if ok, err := postgres.NewAccessControlRepository(db).IsActiveTenantMember(t.Context(), tid, uid); err != nil || ok != named {
					t.Errorf("active member: %v, %v, want %v", ok, err, named)
				}

				mail := &countingEmailer{}
				rep := NewReportScheduler(postgres.NewReportScheduleRepository(db), &fakeStats{}, mail, nil, nil, ReportSchedulerConfig{Interval: time.Minute}, log)
				rep.SetScopeResolver(scope)
				if _, err := rep.Reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
				if sent := mail.sent.Load() > 0; sent != may {
					t.Errorf("report sent: %v, may act %v", sent, may)
				}

				// The assets a scan chooses by a rule, as the scan's owner.
				chosen, err := selections.ResolveAs(t.Context(), tid, uid, everything)
				var refusal *shared.DomainError
				if may && (err != nil || len(chosen.Assets) != 1) {
					t.Errorf("scan selection = %d assets, %v, want the person's one", len(chosen.Assets), err)
				}
				if !may && (len(chosen.Assets) != 0 || !errors.As(err, &refusal) || refusal.Code != assetselection.CodeNoAccess) {
					t.Errorf("scan selection = %d assets, %v, want %s", len(chosen.Assets), err, assetselection.CodeNoAccess)
				}

				if _, err := rules.EvaluateGroup(t.Context(), tid, gid); err != nil {
					t.Errorf("evaluate the group: %v, want the rule paused", err)
				}
				var members int
				var status string
				if err := raw.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM asset_group_members WHERE asset_group_id = g.id), rule_status FROM asset_groups g WHERE id = $1`, gid.String()).Scan(&members, &status); err != nil {
					t.Fatal(err)
				}
				if joined := members == 1; joined != may || (!may && status != "paused") {
					t.Errorf("rule ran: %v (status %s), may act %v", joined, status, may)
				}
			})
		}
	}
}

// A service account may hold no role by design; an active one still acts.
func TestStoredPerson_ServiceAccountWithoutRole_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		testdb.Skipf(t, "DATABASE_URL not set; skipping stored person DB test")
	}
	raw, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(context.Background(), q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	tid, uid := shared.NewID().String(), shared.NewID()
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, 'Acme', 'sa-' || $1::text)`, tid)
	t.Cleanup(func() { exec(`DELETE FROM tenants WHERE id = $1`, tid) })
	exec(`INSERT INTO users (id, email, name, kind, service_tenant_id) VALUES ($1::uuid, $1::text || '@example.com', 'bot', 'service', $2)`, uid.String(), tid)
	exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'viewer')`, uid.String(), tid)
	exec(`DELETE FROM user_roles WHERE user_id = $1`, uid.String())
	org, _ := shared.IDFromString(tid)
	repo := postgres.NewDataScopeRepository(&postgres.DB{DB: raw})
	if ok, err := repo.MayActNow(t.Context(), org, uid); err != nil || !ok {
		t.Errorf("active service account: %v, %v, want true", ok, err)
	}
	exec(`UPDATE users SET status = 'suspended' WHERE id = $1`, uid.String())
	if ok, err := repo.MayActNow(t.Context(), org, uid); err != nil || ok {
		t.Errorf("deactivated service account: %v, %v, want false", ok, err)
	}
}
