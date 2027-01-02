package accesscontrol

import (
	"fmt"
	"strings"

	roledom "github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// RoleNameReservedError refuses a custom role named like a built-in role.
type RoleNameReservedError struct{ Name string }

func (e *RoleNameReservedError) Error() string {
	return fmt.Sprintf("%v: %q is the name of a built-in role", shared.ErrValidation, e.Name)
}

func (e *RoleNameReservedError) Unwrap() error { return shared.ErrValidation }

// requireFreeRoleName refuses a built-in role's name for a custom role that
// people create or rename. Roles the platform makes for a team do not pass here.
func requireFreeRoleName(name string) error {
	if roledom.IsBuiltInName(name) {
		return &RoleNameReservedError{Name: strings.TrimSpace(name)}
	}
	return nil
}
