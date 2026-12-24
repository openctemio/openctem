package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A role held through a team grants its permissions like one assigned
// directly, so its holder is one of the people who may approve or verify.
func TestApproverDirectories_RoleThroughATeam_DB(t *testing.T) {
	fx := newSevFixture(t)
	ctx := context.Background()
	tid := fx.tenant.String()
	resolver, second := fx.analyst, fx.other
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := fx.db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	for _, u := range []shared.ID{resolver, second} {
		exec(`INSERT INTO tenant_members (user_id, tenant_id, role) SELECT $1::uuid, $2::uuid, 'member'
			WHERE NOT EXISTS (SELECT 1 FROM tenant_members WHERE user_id = $1::uuid AND tenant_id = $2::uuid)`, u.String(), tid)
		exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary') ON CONFLICT DO NOTHING`,
			u.String(), tid, fx.asset.String())
	}
	role, team := shared.NewID().String(), shared.NewID().String()
	exec(`INSERT INTO roles (id, tenant_id, slug, name, is_system) VALUES ($1, $2, $3, 'Reviewer', false)`, role, tid, "rev-"+role)
	for _, p := range []string{"findings:verify", "findings:approve", "scans:approve", "findings:vulnerabilities:read", scopeApprovePermission, "attack_surface:scope:exclusions:approve"} {
		exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)`, role, p)
	}
	exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, resolver.String(), tid, role)
	exec(`INSERT INTO groups (id, tenant_id, name, slug, group_type) VALUES ($1, $2, $3, $3, 'team')`, team, tid, "team-"+team)
	exec(`INSERT INTO group_members (group_id, user_id, role) VALUES ($1, $2, 'member')`, team, second.String())
	exec(`INSERT INTO group_role_bindings (tenant_id, group_id, role_id) VALUES ($1, $2, $3)`, tid, team, role)
	// The second person has nothing but the team's role: the member role alone
	// reads what the digest needs.
	exec(`DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2`, second.String(), tid)

	for _, u := range []shared.ID{resolver, second} {
		exec(`INSERT INTO notification_preferences (tenant_id, user_id, email_digest) VALUES ($1, $2, 'daily')
			ON CONFLICT (tenant_id, user_id) DO UPDATE SET email_digest = 'daily'`, tid, u.String())
	}

	pdb := &DB{DB: fx.db}
	dir := NewScopeActorRepository(pdb)
	lists := map[string]func() ([]string, error){
		"scope": func() (out []string, err error) {
			l, err := dir.ScopeApprovers(ctx, fx.tenant)
			for _, a := range l {
				out = append(out, a.UserID)
			}
			return out, err
		},
		"exclusions": func() (out []string, err error) {
			l, err := dir.ExclusionApprovers(ctx, fx.tenant)
			for _, a := range l {
				out = append(out, a.UserID)
			}
			return out, err
		},
		"finding approvers": func() (out []string, err error) {
			l, err := dir.FindingApprovers(ctx, fx.tenant)
			for _, a := range l {
				out = append(out, a.UserID)
			}
			return out, err
		},
		"finding verifiers": func() (out []string, err error) {
			l, err := dir.FindingVerifiers(ctx, fx.tenant)
			for _, a := range l {
				out = append(out, a.UserID)
			}
			return out, err
		},
		"scan approvers": func() (out []string, err error) {
			l, err := NewScanApprovalRepository(pdb).ScanApprovers(ctx, fx.tenant)
			for _, a := range l {
				out = append(out, a.UserID)
			}
			return out, err
		},
	}
	lists["digest recipients"] = func() (out []string, err error) {
		l, err := NewThreatAlertRepository(pdb).DigestRecipients(ctx, fx.tenant)
		for _, a := range l {
			out = append(out, a.UserID.String())
		}
		return out, err
	}
	for name, list := range lists {
		t.Run(name, func(t *testing.T) {
			ids, err := list()
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(ids, resolver.String()) {
				t.Errorf("the direct holder is not listed: %v", ids)
			}
			if !slices.Contains(ids, second.String()) {
				t.Errorf("the holder through a team is not listed: %v", ids)
			}
		})
	}
	t.Run("scan requester profile names the role", func(t *testing.T) {
		p, err := NewScanApprovalRepository(pdb).RequesterProfile(ctx, fx.tenant, second.String())
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(p.Roles, role) {
			t.Errorf("roles = %v, want the team's role", p.Roles)
		}
	})
	t.Run("the resolver may not verify alone", func(t *testing.T) {
		svc := fx.svc("", "")
		svc.SetVerifierDirectory(dir)
		id := fx.resolvedBy(t, resolver)
		if _, err := svc.VerifyFinding(ctx, id.String(), tid, resolver.String()); !errors.Is(err, vulnerability.ErrVerifierIsResolver) {
			t.Errorf("resolver verify = %v, want ErrVerifierIsResolver", err)
		}
	})

	// Whoever may not act now, or lost the role with the team, is in no list.
	for _, c := range []struct{ name, off, on string }{
		{"inactive team", `UPDATE groups SET is_active = false WHERE id = '` + team + `'`, `UPDATE groups SET is_active = true WHERE id = '` + team + `'`},
		{"ended team membership", `UPDATE group_members SET expires_at = now() - interval '1 minute' WHERE group_id = '` + team + `'`,
			`UPDATE group_members SET expires_at = NULL WHERE group_id = '` + team + `'`},
		{"inactive account", `UPDATE users SET status = 'inactive' WHERE id = '` + second.String() + `'`,
			`UPDATE users SET status = 'active' WHERE id = '` + second.String() + `'`},
	} {
		t.Run(c.name, func(t *testing.T) {
			exec(c.off)
			defer exec(c.on)
			for name, list := range lists {
				ids, err := list()
				if err != nil {
					t.Fatal(err)
				}
				if slices.Contains(ids, second.String()) {
					t.Errorf("%s: still listed", name)
				}
			}
		})
	}
}
