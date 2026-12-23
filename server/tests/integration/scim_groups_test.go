package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/scim"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/scimgroup"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// UpdateMemberRole extends scimMemberMgr (scim_provisioning_test.go) to satisfy
// scim.RoleManager for the SCIM group → role mapping, exactly as the server's
// scimMembershipAdapter does: as the actor when there is one, else as SCIM
// provisioning.
func (a scimMemberMgr) UpdateMemberRole(ctx context.Context, tenantID, membershipID shared.ID, role string, actorID *shared.ID, leftGroup string) error {
	actx := auditapp.AuditContext{TenantID: tenantID.String(), ActorEmail: "scim-provisioning"}
	if actorID != nil {
		actx = auditapp.AuditContext{TenantID: tenantID.String(), ActorID: actorID.String()}
	}
	_, err := a.svc.UpdateMemberRole(ctx, membershipID.String(), tenant.UpdateMemberRoleInput{Role: role, LeftGroup: leftGroup}, actx)
	return err
}

// scimTestOwner adds an owner membership to tenantID and returns the user id.
func scimTestOwner(t *testing.T, sqlDB *sql.DB, tenantID shared.ID, role string) shared.ID {
	t.Helper()
	id := shared.NewID()
	email := role + "-" + id.String() + "@scim-owner.test"
	if _, err := sqlDB.Exec(`INSERT INTO users (id, email, name, status, auth_provider, email_verified)
		VALUES ($1, $2, $2, 'active', 'local', true)`, id.String(), email); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	t.Cleanup(func() { _, _ = sqlDB.Exec(`DELETE FROM users WHERE id = $1`, id.String()) })
	if _, err := sqlDB.Exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, $3)`,
		id.String(), tenantID.String(), role); err != nil {
		t.Fatalf("seed membership: %v", err)
	}
	return id
}

// TestSCIMGroups_RoleMapping_RealDB verifies, against real Postgres, that SCIM
// group membership drives a user's tenant role: adding a member to an "admin"
// group promotes them, removing reverts to member, and the highest-privilege
// role-group wins.
func TestSCIMGroups_RoleMapping_RealDB(t *testing.T) {
	sqlDB := setupTestDB(t)
	db := &postgres.DB{DB: sqlDB}
	log := logger.NewNop()
	ctx := context.Background()

	tenantID := createTestTenant(t, sqlDB, "scimgrp")
	domain := fmt.Sprintf("scimgrp-%d.example", time.Now().UnixNano())
	email := "grpuser@" + domain
	t.Cleanup(func() {
		cleanupTestData(sqlDB, tenantID)
		_, _ = sqlDB.Exec("DELETE FROM users WHERE email = $1", email)
	})

	userRepo := postgres.NewUserRepository(db)
	tenantRepo := postgres.NewTenantRepository(db)
	tenantSvc := tenant.NewTenantService(tenantRepo, log)
	mgr := scimMemberMgr{svc: tenantSvc}
	prov := scim.NewProvisioningService(userRepo, tenantRepo, mgr, log)
	prov.SetDomainVerifier(scimVerifiedDomain(t, db, tenantID, domain))
	groupSvc := scim.NewGroupService(postgres.NewScimGroupRepository(db), tenantRepo, mgr, log)

	// Only the owner's mapping makes the "admin" group grant admin (23b S-H1).
	owner := scimTestOwner(t, sqlDB, tenantID, "owner")
	if err := groupSvc.SetRoleMappings(ctx, tenantID, map[string]string{"admin": "admin"}, auditapp.AuditContext{ActorID: owner.String()}); err != nil {
		t.Fatalf("owner maps admin: %v", err)
	}

	// Provision the user: a viewer until a group maps them higher (RFC-058).
	res, _, err := prov.CreateOrActivate(ctx, tenantID, scim.ProvisionInput{UserName: email, Active: true})
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	userID, _ := shared.IDFromString(res.ID)

	roleOf := func() tenantdom.Role {
		m, gerr := tenantRepo.GetMembership(ctx, userID, tenantID)
		if gerr != nil {
			t.Fatalf("get membership: %v", gerr)
		}
		return m.Role()
	}
	if roleOf() != tenantdom.RoleViewer {
		t.Fatalf("initial role = %s, want viewer", roleOf())
	}

	// Create an "admin" group with the user → role becomes admin.
	adminGrp, err := groupSvc.Create(ctx, tenantID, scim.GroupInput{
		DisplayName: "admin", MemberIDs: []shared.ID{userID},
	})
	if err != nil {
		t.Fatalf("create admin group: %v", err)
	}
	if roleOf() != tenantdom.RoleAdmin {
		t.Errorf("after admin group: role = %s, want admin", roleOf())
	}

	// Add the user to a "viewer" group too → admin still wins (highest privilege).
	if _, err := groupSvc.Create(ctx, tenantID, scim.GroupInput{
		DisplayName: "viewer", MemberIDs: []shared.ID{userID},
	}); err != nil {
		t.Fatalf("create viewer group: %v", err)
	}
	if roleOf() != tenantdom.RoleAdmin {
		t.Errorf("admin should win over viewer: role = %s", roleOf())
	}

	// Remove the user from the admin group → now only viewer → role viewer.
	if _, err := groupSvc.PatchMembers(ctx, tenantID, adminGrp.ID(), nil, []shared.ID{userID}); err != nil {
		t.Fatalf("patch remove from admin: %v", err)
	}
	if roleOf() != tenantdom.RoleViewer {
		t.Errorf("after removing from admin (still in viewer): role = %s, want viewer", roleOf())
	}

	// Delete the viewer group → no role-group left → the role is kept (a
	// group change never raises anyone by default).
	viewerGroups, _ := groupSvc.List(ctx, tenantID)
	for _, g := range viewerGroups {
		if g.DisplayName() == "viewer" {
			if err := groupSvc.Delete(ctx, tenantID, g.ID()); err != nil {
				t.Fatalf("delete viewer group: %v", err)
			}
		}
	}
	if roleOf() != tenantdom.RoleViewer {
		t.Errorf("after all role-groups gone: role = %s, want viewer", roleOf())
	}
}

// TestSCIMGroups_ConfigurableMapping_RealDB verifies that a per-tenant group →
// role override (for arbitrary IdP group names) drives the role against real SQL.
func TestSCIMGroups_ConfigurableMapping_RealDB(t *testing.T) {
	sqlDB := setupTestDB(t)
	db := &postgres.DB{DB: sqlDB}
	log := logger.NewNop()
	ctx := context.Background()

	tenantID := createTestTenant(t, sqlDB, "scimmap")
	domain := fmt.Sprintf("scimmap-%d.example", time.Now().UnixNano())
	email := "mapuser@" + domain
	t.Cleanup(func() {
		cleanupTestData(sqlDB, tenantID)
		_, _ = sqlDB.Exec("DELETE FROM users WHERE email = $1", email)
	})

	userRepo := postgres.NewUserRepository(db)
	tenantRepo := postgres.NewTenantRepository(db)
	tenantSvc := tenant.NewTenantService(tenantRepo, log)
	mgr := scimMemberMgr{svc: tenantSvc}
	prov := scim.NewProvisioningService(userRepo, tenantRepo, mgr, log)
	prov.SetDomainVerifier(scimVerifiedDomain(t, db, tenantID, domain))
	groupSvc := scim.NewGroupService(postgres.NewScimGroupRepository(db), tenantRepo, mgr, log)

	res, _, err := prov.CreateOrActivate(ctx, tenantID, scim.ProvisionInput{UserName: email, Active: true})
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	userID, _ := shared.IDFromString(res.ID)

	roleOf := func() tenantdom.Role {
		m, _ := tenantRepo.GetMembership(ctx, userID, tenantID)
		return m.Role()
	}

	// The owner maps an arbitrary IdP group name to admin.
	owner := scimTestOwner(t, sqlDB, tenantID, "owner")
	ownerCtx := auditapp.AuditContext{ActorID: owner.String()}
	if err := groupSvc.SetRoleMappings(ctx, tenantID, map[string]string{"Acme-OpenCTEM-Admins": "admin"}, ownerCtx); err != nil {
		t.Fatalf("set mappings: %v", err)
	}

	// A group with that name (not "admin") now promotes via the mapping.
	if _, err := groupSvc.Create(ctx, tenantID, scim.GroupInput{
		DisplayName: "Acme-OpenCTEM-Admins", MemberIDs: []shared.ID{userID},
	}); err != nil {
		t.Fatalf("create mapped group: %v", err)
	}
	if roleOf() != tenantdom.RoleAdmin {
		t.Errorf("mapped group should promote to admin, got %s", roleOf())
	}

	// Round-trip the mapping read.
	got, err := groupSvc.GetRoleMappings(ctx, tenantID)
	if err != nil {
		t.Fatalf("get mappings: %v", err)
	}
	if got["acme-openctem-admins"] != "admin" {
		t.Errorf("mapping read mismatch: %v", got)
	}

	// An invalid role is rejected.
	if err := groupSvc.SetRoleMappings(ctx, tenantID, map[string]string{"x": "owner"}, ownerCtx); err == nil {
		t.Error("mapping to owner must be rejected")
	}
}

// TestSCIMGroups_Repository_RoundTrip checks the group repository CRUD + member
// ops against real SQL.
func TestSCIMGroups_Repository_RoundTrip(t *testing.T) {
	sqlDB := setupTestDB(t)
	db := &postgres.DB{DB: sqlDB}
	ctx := context.Background()

	tenantID := createTestTenant(t, sqlDB, "scimgrp-repo")
	u1 := createTestUser(t, sqlDB, "g1@example.com", "G One")
	u2 := createTestUser(t, sqlDB, "g2@example.com", "G Two")
	t.Cleanup(func() {
		cleanupTestData(sqlDB, tenantID)
		_, _ = sqlDB.Exec("DELETE FROM users WHERE email IN ('g1@example.com','g2@example.com')")
	})

	repo := postgres.NewScimGroupRepository(db)
	g := scimgroup.New(shared.NewID(), tenantID, "Engineering", "", []shared.ID{u1})
	if err := repo.Create(ctx, g); err != nil {
		t.Fatalf("create: %v", err)
	}

	got, err := repo.GetByID(ctx, tenantID, g.ID())
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.DisplayName() != "Engineering" || len(got.Members()) != 1 || got.Members()[0] != u1 {
		t.Fatalf("round-trip mismatch: name=%s members=%v", got.DisplayName(), got.Members())
	}

	if err := repo.AddMembers(ctx, tenantID, g.ID(), []shared.ID{u2}); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := repo.RemoveMembers(ctx, tenantID, g.ID(), []shared.ID{u1}); err != nil {
		t.Fatalf("remove: %v", err)
	}
	names, err := repo.RoleGroupNamesForUser(ctx, tenantID, u2)
	if err != nil {
		t.Fatalf("names for user: %v", err)
	}
	if len(names) != 1 || names[0] != "Engineering" {
		t.Errorf("group names for u2 = %v, want [Engineering]", names)
	}
	// u1 removed → no groups.
	if n, _ := repo.RoleGroupNamesForUser(ctx, tenantID, u1); len(n) != 0 {
		t.Errorf("u1 should have no groups after removal, got %v", n)
	}

	if err := repo.Delete(ctx, tenantID, g.ID()); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := repo.GetByID(ctx, tenantID, g.ID()); err == nil {
		t.Error("group should be gone after delete")
	}
}

// TestSCIMGroups_AdminMappingOwnerOnly_RealDB: against real Postgres and the
// real tenant + audit services, an administrator cannot demote a peer
// administrator through the SCIM group mappings (23b S-H1); the owner can
// configure an admin mapping; the mapping change and every SCIM-driven role
// change are audited at High, a push naming the SCIM token that made it.
func TestSCIMGroups_AdminMappingOwnerOnly_RealDB(t *testing.T) {
	sqlDB := setupTestDB(t)
	db := &postgres.DB{DB: sqlDB}
	log := logger.NewNop()
	ctx := context.Background()

	tenantID := createTestTenant(t, sqlDB, "scimowner")
	t.Cleanup(func() {
		_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM audit_log_chain WHERE tenant_id = $1`, tenantID.String())
		_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM audit_logs WHERE tenant_id = $1`, tenantID.String())
		cleanupTestData(sqlDB, tenantID)
	})

	tenantRepo := postgres.NewTenantRepository(db)
	auditSvc := auditapp.NewAuditService(postgres.NewAuditRepository(db), log)
	tenantSvc := tenant.NewTenantService(tenantRepo, log, tenant.WithTenantAuditService(auditSvc))
	groupSvc := scim.NewGroupService(postgres.NewScimGroupRepository(db), tenantRepo, scimMemberMgr{svc: tenantSvc}, log)
	groupSvc.SetAuditService(auditSvc)

	owner := scimTestOwner(t, sqlDB, tenantID, "owner")
	admin := scimTestOwner(t, sqlDB, tenantID, "admin")
	peer := scimTestOwner(t, sqlDB, tenantID, "admin")
	newbie := scimTestOwner(t, sqlDB, tenantID, "member")
	roleOf := func(uid shared.ID) tenantdom.Role {
		t.Helper()
		m, err := tenantRepo.GetMembership(ctx, uid, tenantID)
		if err != nil {
			t.Fatalf("membership: %v", err)
		}
		return m.Role()
	}

	// The owner maps the IT admins group to admin; the peer is in it.
	if err := groupSvc.SetRoleMappings(ctx, tenantID, map[string]string{"IT-Admins": "admin"}, auditapp.AuditContext{ActorID: owner.String()}); err != nil {
		t.Fatalf("owner sets admin mapping: %v", err)
	}
	var byOwner bool
	var by sql.NullString
	if err := sqlDB.QueryRow(`SELECT configured_by, configured_by_owner FROM scim_group_role_mappings
		WHERE tenant_id = $1 AND group_name = 'it-admins'`, tenantID.String()).Scan(&by, &byOwner); err != nil {
		t.Fatal(err)
	}
	if !byOwner || by.String != owner.String() {
		t.Fatalf("mapping provenance = %v/%v, want configured by the owner", by.String, byOwner)
	}

	// The IdP pushes the group with the peer and a newcomer (SCIM token request).
	scimCtx := auditapp.WithSCIMTokenActor(ctx, shared.NewID().String(), "scim_tst")
	if _, err := groupSvc.Create(scimCtx, tenantID, scim.GroupInput{DisplayName: "IT-Admins", MemberIDs: []shared.ID{peer, newbie}}); err != nil {
		t.Fatalf("push group: %v", err)
	}
	if roleOf(newbie) != tenantdom.RoleAdmin {
		t.Fatalf("newcomer in the owner-mapped group: %s, want admin", roleOf(newbie))
	}

	// The admin tries to demote the peer by remapping the group: refused, nothing changes.
	err := groupSvc.SetRoleMappings(ctx, tenantID, map[string]string{"IT-Admins": "viewer"}, auditapp.AuditContext{ActorID: admin.String()})
	if !errors.Is(err, scim.ErrOwnerRequiredForAdminMapping) {
		t.Fatalf("admin remaps the admin group: err = %v, want owner required", err)
	}
	if roleOf(peer) != tenantdom.RoleAdmin || roleOf(newbie) != tenantdom.RoleAdmin {
		t.Errorf("a refused remap demoted someone: peer %s newcomer %s", roleOf(peer), roleOf(newbie))
	}
	var role string
	if err := sqlDB.QueryRow(`SELECT role FROM scim_group_role_mappings WHERE tenant_id = $1 AND group_name = 'it-admins'`,
		tenantID.String()).Scan(&role); err != nil || role != "admin" {
		t.Errorf("mapping after refused remap = %q (%v), want admin", role, err)
	}

	// Audit: the owner's mapping change, High, with the group's before/after.
	var actor, severity string
	var changes []byte
	if err := sqlDB.QueryRow(`SELECT actor_id::text, severity, changes FROM audit_logs
		WHERE tenant_id = $1 AND action = 'scim.group_mappings_updated'`, tenantID.String()).Scan(&actor, &severity, &changes); err != nil {
		t.Fatalf("mapping audit row: %v", err)
	}
	if actor != owner.String() || severity != "high" {
		t.Errorf("mapping audit actor %s severity %s, want the owner at high", actor, severity)
	}
	var ch struct {
		After map[string]any `json:"after"`
	}
	if err := json.Unmarshal(changes, &ch); err != nil || ch.After["mapping:it-admins"] != "admin" {
		t.Errorf("mapping audit changes = %s (%v)", changes, err)
	}

	// Audit: the push's role change, High, naming the SCIM token.
	var meta []byte
	if err := sqlDB.QueryRow(`SELECT severity, metadata FROM audit_logs
		WHERE tenant_id = $1 AND action = 'member.role_changed' ORDER BY logged_at DESC LIMIT 1`,
		tenantID.String()).Scan(&severity, &meta); err != nil {
		t.Fatalf("role change audit row: %v", err)
	}
	var m map[string]any
	_ = json.Unmarshal(meta, &m)
	if severity != "high" || m["auth_method"] != "scim_token" || m["scim_token_prefix"] != "scim_tst" {
		t.Errorf("role change audit = %s %s, want high with the SCIM token", severity, meta)
	}
}

// TestSCIMGroups_ListPage_RealDB: the displayName / externalId lookup an
// identity provider makes before it creates a group, and paging, against
// real Postgres; another organization's groups never appear.
func TestSCIMGroups_ListPage_RealDB(t *testing.T) {
	sqlDB := setupTestDB(t)
	db := &postgres.DB{DB: sqlDB}
	ctx := context.Background()

	tenantID := createTestTenant(t, sqlDB, "scimgrp-page")
	otherID := createTestTenant(t, sqlDB, "scimgrp-page-other")
	t.Cleanup(func() {
		cleanupTestData(sqlDB, tenantID)
		cleanupTestData(sqlDB, otherID)
	})
	repo := postgres.NewScimGroupRepository(db)
	for i := range 5 {
		g := scimgroup.New(shared.NewID(), tenantID, fmt.Sprintf("Team %d", i), fmt.Sprintf("ext-%d", i), nil)
		if err := repo.Create(ctx, g); err != nil {
			t.Fatalf("create: %v", err)
		}
		time.Sleep(2 * time.Millisecond) // created_at order
	}
	if err := repo.Create(ctx, scimgroup.New(shared.NewID(), otherID, "Team 1", "ext-1", nil)); err != nil {
		t.Fatalf("create other: %v", err)
	}

	page, total, err := repo.ListPage(ctx, tenantID, scimgroup.ListFilter{}, 1, 2)
	if err != nil || total != 5 || len(page) != 2 || page[0].DisplayName() != "Team 1" || page[1].DisplayName() != "Team 2" {
		t.Fatalf("page: total=%d len=%d err=%v", total, len(page), err)
	}
	page, total, _ = repo.ListPage(ctx, tenantID, scimgroup.ListFilter{DisplayName: "team 3"}, 0, 100)
	if total != 1 || len(page) != 1 || page[0].DisplayName() != "Team 3" {
		t.Fatalf("displayName (case-insensitive): total=%d len=%d", total, len(page))
	}
	page, total, _ = repo.ListPage(ctx, tenantID, scimgroup.ListFilter{ExternalID: "EXT-4"}, 0, 100)
	if total != 0 || len(page) != 0 {
		t.Fatalf("externalId is exact: total=%d", total)
	}
	page, total, _ = repo.ListPage(ctx, otherID, scimgroup.ListFilter{DisplayName: "Team 1"}, 0, 100)
	if total != 1 || len(page) != 1 || page[0].TenantID() != otherID {
		t.Fatalf("other tenant: total=%d", total)
	}
	page, total, _ = repo.ListPage(ctx, tenantID, scimgroup.ListFilter{}, 10, 100)
	if total != 5 || len(page) != 0 {
		t.Fatalf("past the end: total=%d len=%d", total, len(page))
	}
	if _, total, _ = repo.ListPage(ctx, tenantID, scimgroup.ListFilter{}, 0, 0); total != 5 {
		t.Fatalf("count only: %d", total)
	}
}

// Leaving the group that gave a role lowers the person to viewer and the ONE
// audit entry of that change names the group, the old role and the new role.
// A role change that no group left caused carries no group.
func TestSCIMGroups_LeavingGroupAuditNamesGroup_RealDB(t *testing.T) {
	sqlDB := setupTestDB(t)
	db := &postgres.DB{DB: sqlDB}
	log := logger.NewNop()
	ctx := context.Background()

	tenantID := createTestTenant(t, sqlDB, "scimleft")
	t.Cleanup(func() {
		_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM audit_log_chain WHERE tenant_id = $1`, tenantID.String())
		_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM audit_logs WHERE tenant_id = $1`, tenantID.String())
		cleanupTestData(sqlDB, tenantID)
	})

	tenantRepo := postgres.NewTenantRepository(db)
	auditSvc := auditapp.NewAuditService(postgres.NewAuditRepository(db), log)
	tenantSvc := tenant.NewTenantService(tenantRepo, log, tenant.WithTenantAuditService(auditSvc))
	groupSvc := scim.NewGroupService(postgres.NewScimGroupRepository(db), tenantRepo, scimMemberMgr{svc: tenantSvc}, log)
	groupSvc.SetAuditService(auditSvc)

	owner := scimTestOwner(t, sqlDB, tenantID, "owner")
	person := scimTestOwner(t, sqlDB, tenantID, "viewer")
	other := scimTestOwner(t, sqlDB, tenantID, "member")

	// The group name comes from the identity provider: a control character
	// and a very long tail must not reach the audit entry as they are.
	name := "Analysts\u202e\u200b" + strings.Repeat("x", 200)
	if err := groupSvc.SetRoleMappings(ctx, tenantID, map[string]string{name: "member"}, auditapp.AuditContext{ActorID: owner.String()}); err != nil {
		t.Fatalf("map group: %v", err)
	}
	g, err := groupSvc.Create(ctx, tenantID, scim.GroupInput{DisplayName: name, MemberIDs: []shared.ID{person}})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	if _, err := groupSvc.PatchMembers(ctx, tenantID, g.ID(), nil, []shared.ID{person}); err != nil {
		t.Fatalf("leave group: %v", err)
	}
	m, err := tenantRepo.GetMembership(ctx, person, tenantID)
	if err != nil || m.Role() != tenantdom.RoleViewer {
		t.Fatalf("role after leaving = %v (%v), want viewer", m, err)
	}

	type row struct{ message, changes, meta string }
	rowsFor := func(membershipID string) []row {
		t.Helper()
		rs, qerr := sqlDB.QueryContext(ctx, `SELECT COALESCE(message,''), COALESCE(changes::text,''), COALESCE(metadata::text,'')
			FROM audit_logs WHERE tenant_id = $1 AND action = 'member.role_changed' AND resource_id = $2 ORDER BY logged_at`,
			tenantID.String(), membershipID)
		if qerr != nil {
			t.Fatal(qerr)
		}
		defer rs.Close()
		var out []row
		for rs.Next() {
			var r row
			if serr := rs.Scan(&r.message, &r.changes, &r.meta); serr != nil {
				t.Fatal(serr)
			}
			out = append(out, r)
		}
		if serr := rs.Err(); serr != nil {
			t.Fatal(serr)
		}
		return out
	}

	got := rowsFor(m.ID().String())
	// Joining the group raised viewer to member (no group); leaving lowered it.
	if len(got) != 2 {
		t.Fatalf("role_changed entries = %d (%+v), want 2: the join and the leave, one entry each", len(got), got)
	}
	join, leave := got[0], got[1]
	if strings.Contains(join.meta, "scim_group_left") {
		t.Errorf("the join entry carries a group: %s", join.meta)
	}
	var meta map[string]any
	if err := json.Unmarshal([]byte(leave.meta), &meta); err != nil {
		t.Fatalf("metadata: %v", err)
	}
	grp, _ := meta["scim_group_left"].(string)
	if !strings.HasPrefix(grp, "Analysts") || strings.ContainsAny(grp, "\u202e\u200b") || len([]rune(grp)) > 100 {
		t.Errorf("scim_group_left = %q, want the cleaned and bounded group name", grp)
	}
	for _, want := range []string{"member", "viewer"} {
		if !strings.Contains(leave.changes, want) {
			t.Errorf("changes %s lack the role %q", leave.changes, want)
		}
	}
	if !strings.Contains(leave.message, "member") || !strings.Contains(leave.message, "viewer") || !strings.Contains(leave.message, "Analysts") {
		t.Errorf("message %q lacks the roles or the group", leave.message)
	}

	// A change not caused by leaving a group carries no group.
	om, err := tenantRepo.GetMembership(ctx, other, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tenantSvc.UpdateMemberRole(ctx, om.ID().String(), tenant.UpdateMemberRoleInput{Role: "viewer"},
		auditapp.AuditContext{TenantID: tenantID.String(), ActorID: owner.String()}); err != nil {
		t.Fatalf("manual role change: %v", err)
	}
	manual := rowsFor(om.ID().String())
	if len(manual) != 1 {
		t.Fatalf("manual change entries = %d, want 1", len(manual))
	}
	if strings.Contains(manual[0].meta, "scim_group_left") || strings.Contains(manual[0].message, "directory group") {
		t.Errorf("a manual role change names a group: %+v", manual[0])
	}
}
