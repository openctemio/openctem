package server

import (
	refusedsigninapp "github.com/openctemio/openctem/server/internal/app/refusedsignin"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// refusedSignInKeyLabel binds the key the addresses are hashed with to this
// one purpose. A new label, or a new session secret, makes the rows written
// before unreadable; they go within 30 days.
const refusedSignInKeyLabel = "openctem/refused-sign-ins/v1"

// wireRefusedSignIns builds the record of refused sign-ins
// (docs/specs/refused-sign-ins-stay-visible.md) and hands it to the sign-in
// paths.
func wireRefusedSignIns(svc *Services, db *postgres.DB, cfg *config.Config, log *logger.Logger) {
	svc.RefusedSignIns = refusedsigninapp.NewService(postgres.NewRefusedSignInRepository(db),
		deriveKey(cfg.Auth.JWTSecret, refusedSignInKeyLabel), log)
	if svc.Auth != nil {
		svc.Auth.SetRefusedSignInRecorder(svc.RefusedSignIns)
	}
	if svc.OAuth != nil {
		svc.OAuth.SetRefusedSignInRecorder(svc.RefusedSignIns)
	}
}
