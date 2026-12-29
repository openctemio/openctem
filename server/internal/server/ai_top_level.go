package server

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/tenantai"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// nameKeptAIChoices ties the organizations' earlier choices of restricted data for the
// platform's AI model to that model (docs/architecture/ai-use-cases.md). A failure
// leaves them in force until the next start.
func nameKeptAIChoices(ctx context.Context, ai *tenantai.Service, log *logger.Logger) {
	if ai == nil {
		return
	}
	if err := ai.NameKeptTopLevels(ctx); err != nil {
		log.Warn("earlier AI data choices were not tied to the platform's model", "error", logger.SanitizeError(err))
	}
}
