package handler

// Who may loosen an AI setting (docs/specs/ai-rights.md, R7).

import (
	"context"
	"net/http"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/ailimit"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// aiErrLooseningAdmin: the change turns something on or raises it, and its person
// may only tighten.
const aiErrLooseningAdmin apierror.Code = "AI_LOOSENING_ADMIN"

// aiAuthority is what the caller may do with an AI setting: anything as an owner or
// administrator, else only tighten.
func aiAuthority(ctx context.Context) ailimit.Authority {
	return ailimit.Authority(middleware.IsAdmin(ctx) && middleware.HasPermission(ctx, permission.SettingsWrite.String()))
}

func writeAILooseningRefused(w http.ResponseWriter) {
	apierror.New(http.StatusForbidden, aiErrLooseningAdmin,
		"You can pause AI and lower its limits. Only an owner or administrator can turn it on or raise a limit.").WriteJSON(w)
}
