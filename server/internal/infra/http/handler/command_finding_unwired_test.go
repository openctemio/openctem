package handler

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// The permission alone does not open a command about a finding: a handler that
// cannot check the finding refuses.
func TestCommandAboutFinding_RefusedWithoutTheMeansToCheck(t *testing.T) {
	ctx := context.WithValue(t.Context(), middleware.PermissionsKey, []string{permission.FindingsRead.String()})
	h := NewCommandHandler(nil, validator.New(), logger.NewNop())
	if h.mayReadFinding(ctx, shared.NewID(), shared.NewID()) {
		t.Error("a finding nothing can check is readable")
	}
}
