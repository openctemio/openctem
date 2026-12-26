package server

import (
	"context"
	"database/sql"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// warnAIAutomationsRefused counts, at every start and so right after an upgrade, the
// live automations whose AI step is refused because of their owner. `server doctor`
// reports the same number. It changes nothing and never stops the start. The count is
// of the whole installation; no name leaves it.
func warnAIAutomationsRefused(ctx context.Context, db *sql.DB, log *logger.Logger) {
	n, err := postgres.CountAIAutomationsRefused(ctx, db)
	if err != nil {
		log.Warn("automation owner check failed; skipping", "error", err)
		return
	}
	if n > 0 {
		log.Warn("live automations ask the AI with an owner who may not",
			"count", n,
			"impact", "that step is refused until it is repaired",
			"remediation", "the page of each automation names the missing permission; its organization's administrators were or will be told at the first refused run")
	}
}
