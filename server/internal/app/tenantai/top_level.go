package tenantai

import (
	"context"
	"fmt"

	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Data class restricted and the connection it was chosen for (tenant.AITopLevel),
// the same for the assistant and every use case.

// ErrRestrictedNotOffered refuses data class restricted while the organization
// uses the platform's model and that one is not marked as internal.
var ErrRestrictedNotOffered = fmt.Errorf("%w: restricted data is sent only to your organization's own AI provider, or to a platform model marked as internal", shared.ErrValidation)

// SetInternalModel wires the platform's mark of its model (platformai.Service).
// Without it the platform's model never gets restricted data by a new choice.
func (s *Service) SetInternalModel(src InternalModelReader) { s.internal = src }

// withPlatform adds what is known of the platform's model to settings that use it.
// A mark that cannot be read is no mark.
func (s *Service) withPlatform(ctx context.Context, a tenant.AISettings) tenant.AISettings {
	a.Internal = tenant.AIInternalModel{}
	if s.internal == nil || a.ConfiguredConnection().ID != tenant.AIConnectionPlatform {
		return a
	}
	m, err := s.internal.InternalModel(ctx)
	if err != nil {
		s.log.Warn("the platform's AI model cannot be read; restricted data is not sent to it", "error", logger.SanitizeError(err))
		return a
	}
	a.Internal = m
	return a
}

// connection is where the organization's AI requests go, also while AI is off.
func (s *Service) connection(ctx context.Context, tenantID shared.ID) (tenant.AIConnection, error) {
	a, err := s.repo.Get(ctx, tenantID, tenant.AISettings{})
	if err != nil {
		return tenant.AIConnection{}, err
	}
	return s.withPlatform(ctx, a).ConfiguredConnection(), nil
}

// RestrictedOffered reports whether the organization can choose restricted now.
func (s *Service) RestrictedOffered(ctx context.Context, tenantID string) (bool, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return false, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	conn, err := s.connection(ctx, tid)
	return conn.MayHaveTopLevel(), err
}

// top is a ceiling with the connection restricted was chosen for.
type top struct {
	ceiling aidom.DataClass
	chosen  *tenant.AITopLevel
}

// chooseTop is what saving next keeps as the connection restricted is for. before
// is the setting in force on conn.
func chooseTop(conn tenant.AIConnection, before top, next aidom.DataClass) (*tenant.AITopLevel, error) {
	switch {
	case next != aidom.DataClassRestricted:
		return nil, nil
	case before.ceiling == aidom.DataClassRestricted:
		return before.chosen, nil // in force and unchanged
	case !conn.MayHaveTopLevel():
		return nil, ErrRestrictedNotOffered
	}
	return conn.ChosenTopLevel(), nil
}

// sameAIConnection reports settings whose requests go to the same place: the same
// source and, for an own provider, the same provider, address and model.
func sameAIConnection(a, b tenant.AISettings) bool {
	ca, cb := a.ConfiguredConnection(), b.ConfiguredConnection()
	return ca.ID == cb.ID && ca.Provider == cb.Provider && ca.BaseURL == cb.BaseURL && ca.Model == cb.Model
}

// restrictedInForce reports whether the assistant or a use case sends restricted
// data on conn.
func (s *Service) restrictedInForce(ctx context.Context, tenantID shared.ID, conn tenant.AIConnection) (bool, error) {
	if store, ok := s.useCaseStore(); ok {
		pol, err := store.GetUseCases(ctx, tenantID)
		if err != nil {
			return false, err
		}
		for _, uc := range aidom.UseCases() {
			if pol.For(uc).At(conn).Ceiling == aidom.DataClassRestricted {
				return true, nil
			}
		}
	}
	if store, ok := s.assistantStore(); ok {
		set, err := store.GetAssistant(ctx, tenantID)
		if err != nil {
			return false, err
		}
		return set.At(conn).Ceiling == aidom.DataClassRestricted, nil
	}
	return false, nil
}
