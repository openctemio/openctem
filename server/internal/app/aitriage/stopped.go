package aitriage

import (
	"context"
	"errors"

	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

var errModulesUnread = errors.New("the organization's modules were not read")

// AutonomySwitch answers whether the organization holds changes by AI without a
// person now (docs/architecture/ai-autonomy.md).
type AutonomySwitch interface {
	AutomaticChangesPaused(ctx context.Context, tenantID shared.ID) (bool, error)
}

// SetAutonomy wires the organization's switch for changes without a person.
// Without it no request is filed.
func (s *AITriageService) SetAutonomy(a AutonomySwitch) { s.autonomy = a }

// stoppedNow reads again, right before a result is used, what was read before the
// model was asked: the model takes its time, and an administrator may have
// turned AI off or paused it meanwhile. why says so ("" = goes on); set is the
// use case as it is now. SECURITY: what cannot be read counts as turned off.
func (s *AITriageService) stoppedNow(ctx context.Context, tenantID shared.ID) (why string, set aidom.UseCaseSetting) {
	unread := func(what string, err error) (string, aidom.UseCaseSetting) {
		s.logger.Error("AI triage: result kept as a suggestion, a switch was not read", "tenant_id", tenantID.String(), "switch", what, "error", err)
		return aitriagedom.NotFiledUnread, set
	}
	settings, err := s.loadAISettings(ctx, tenantID)
	if err != nil {
		return unread("settings", err)
	}
	moduleOff := false
	if s.modules != nil {
		states, _, read := s.modules.TenantModuleStateSnapshot(ctx, tenantID.String())
		if !read {
			return unread("module", errModulesUnread)
		}
		_, moduleOff = states[moduledom.ModuleAITriage]
	}
	mode := settings.EffectiveMode()
	if moduleOff || mode == tenant.AIModeDisabled || s.ownProviderBlocked(ctx, mode) || (mode != tenant.AIModeBYOK && !s.platformOn(ctx)) {
		return aitriagedom.NotFiledAIOff, set
	}
	if set, err = s.triageSetting(ctx, tenantID, settings.Connection()); err != nil {
		return unread("use case", err)
	}
	if set.Mode == aidom.UseCaseOff {
		return aitriagedom.NotFiledAIOff, set
	}
	if s.queue != nil {
		connection, _, err := s.connectionOf(ctx, tenantID)
		if err != nil {
			return unread("connection", err)
		}
		at, err := s.queue.PausedSince(ctx, connection, aitriagedom.PauseOrg(tenantID))
		if err != nil {
			return unread("pause", err)
		}
		if at != nil {
			return aitriagedom.NotFiledPaused, set
		}
	}
	return "", set
}

// changesHeld says why the verdict may start nothing by itself although AI is on
// ("" = it may).
func (s *AITriageService) changesHeld(ctx context.Context, tenantID shared.ID) string {
	if s.autonomy == nil {
		return aitriagedom.NotFiledUnread
	}
	paused, err := s.autonomy.AutomaticChangesPaused(ctx, tenantID)
	switch {
	case err != nil:
		s.logger.Error("AI triage: changes without a person held, the switch was not read", "tenant_id", tenantID.String(), "error", err)
		return aitriagedom.NotFiledUnread
	case paused:
		return aitriagedom.NotFiledPaused
	}
	return ""
}
