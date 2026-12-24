package tenantai

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// InternalModelReader answers whether the platform's model is marked as
// internal (platformai.Service).
type InternalModelReader interface {
	InternalModel(ctx context.Context) (tenant.AIInternalModel, error)
}

// WithInternalModel adds the platform's mark to the settings of every
// organization that uses the platform's model, as they are read
// (docs/specs/ai-internal-platform-model.md). Everything that sends finding
// data reads its settings through it: the same value decides the masking and is
// checked again by the AI client before each call. A mark that cannot be read
// is no mark: the organization gets masked data.
func WithInternalModel(repo tenant.AISettingsRepository, src InternalModelReader, log *logger.Logger) tenant.AISettingsRepository {
	return internalModelSettings{AISettingsRepository: repo, src: src, log: log}
}

type internalModelSettings struct {
	tenant.AISettingsRepository
	src InternalModelReader
	log *logger.Logger
}

// Get implements tenant.AISettingsRepository.
func (r internalModelSettings) Get(ctx context.Context, tenantID shared.ID, defaults tenant.AISettings) (tenant.AISettings, error) {
	s, err := r.AISettingsRepository.Get(ctx, tenantID, defaults)
	if err != nil {
		return s, err
	}
	s.Internal = tenant.AIInternalModel{}
	if s.EffectiveMode() != tenant.AIModePlatform {
		return s, nil
	}
	m, err := r.src.InternalModel(ctx)
	if err != nil {
		r.log.Warn("the mark of the platform's AI model cannot be read; masking", "error", logger.SanitizeError(err))
		return s, nil
	}
	s.Internal = m
	return s, nil
}
