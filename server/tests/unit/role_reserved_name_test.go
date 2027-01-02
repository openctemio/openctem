package unit

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A custom role cannot be created with a built-in role's name: people read the
// name, not the key, when they decide whom to give it to.
func TestRoleReservedName_CreateRefused(t *testing.T) {
	svc, repo, tid, owner, _ := templateService(t)
	before := len(repo.roles)
	for _, name := range []string{"Owner", " administrator ", "Remediation lead", "Người khắc phục", "CHỦ SỞ HỮU"} {
		_, err := svc.CreateRole(context.Background(), accesscontrol.CreateRoleInput{
			TenantID: tid.String(), Slug: "our-own", Name: name,
		}, owner.String(), auditapp.AuditContext{ActorID: owner.String()})
		var refused *accesscontrol.RoleNameReservedError
		if !errors.As(err, &refused) || !errors.Is(err, shared.ErrValidation) {
			t.Errorf("create %q: %v", name, err)
		}
	}
	if len(repo.roles) != before {
		t.Error("a refused role was stored")
	}
	if _, err := svc.CreateRole(context.Background(), accesscontrol.CreateRoleInput{
		TenantID: tid.String(), Slug: "payments-viewer", Name: "Payments viewer",
	}, owner.String(), auditapp.AuditContext{ActorID: owner.String()}); err != nil {
		t.Errorf("a free name: %v", err)
	}
}

// Renaming to a built-in name is refused. A role that already has one stays
// editable as long as its name stays.
func TestRoleReservedName_Rename(t *testing.T) {
	svc, repo, tid, owner, _ := templateService(t)
	free := role.New(tid, "payments", "Payments", "", 10, false, nil, owner)
	old := role.New(tid, "our-viewer", "Viewer", "", 10, false, nil, owner)
	repo.roles[free.ID().String()], repo.roles[old.ID().String()] = free, old
	save := func(r *role.Role, name, description string) error {
		_, err := svc.UpdateRole(context.Background(), tid.String(), r.ID().String(),
			accesscontrol.UpdateRoleInput{Name: &name, Description: &description}, auditapp.AuditContext{ActorID: owner.String()})
		return err
	}
	var refused *accesscontrol.RoleNameReservedError
	if err := save(free, "người xem", "x"); !errors.As(err, &refused) {
		t.Errorf("rename to a built-in name: %v", err)
	}
	if free.Name() != "Payments" || free.Description() != "" {
		t.Errorf("the refused save changed the role: %q %q", free.Name(), free.Description())
	}
	if err := save(old, "Viewer", "Reads payments"); err != nil {
		t.Errorf("saving without a new name: %v", err)
	}
	if err := save(old, "Owner", ""); !errors.As(err, &refused) {
		t.Errorf("one built-in name to another: %v", err)
	}
	if err := save(old, "Payments readers", ""); err != nil {
		t.Errorf("to a free name: %v", err)
	}
}
