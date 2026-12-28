package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"time"

	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A connector's synced names and addresses enter the scope as the system, so
// who decided what it syncs matters: a member who sees only part of the
// assets may set a connector up, but what it syncs waits until somebody with
// access to all assets confirms the connector once.

var (
	// ErrConnectorNeedsFullAccess: confirming a connector is for members with
	// access to all assets.
	ErrConnectorNeedsFullAccess = shared.NewDomainError("CONNECTOR_NEEDS_FULL_ACCESS",
		"confirming the connector needs access to all assets", shared.ErrForbidden)
	// ErrConnectorChanged: the connector changed after the caller read it, or
	// it no longer waits.
	ErrConnectorChanged = shared.NewDomainError("CONNECTOR_CHANGED",
		"the connector changed since you opened it; check it again", shared.ErrConflict)
)

// AssetAccess tells who sees every asset (*scope.Service).
type AssetAccess interface {
	SeesAllAssets(ctx context.Context, tenantID string) (bool, error)
	// FullAccessAmong returns the first limit of the people who see every
	// asset of the organization.
	FullAccessAmong(ctx context.Context, tenantID shared.ID, people []scopedom.Approver, limit int) ([]scopedom.Approver, error)
}

// ConnectorManagers lists the people who may manage connectors
// (*postgres.ScopeActorRepository).
type ConnectorManagers interface {
	ConnectorManagers(ctx context.Context, tenantID shared.ID) ([]scopedom.Approver, error)
}

// ConnectorStore writes a connector's row without what its sync owns
// (*postgres.IntegrationRepository).
type ConnectorStore interface {
	// SaveConnectorSettings stores the settings and the hold together, only
	// while both still are the ones in before (false: they are not), and
	// returns the hold as stored.
	SaveConnectorSettings(ctx context.Context, i *integrationdom.Integration, before integrationdom.ConnectorSettings,
		hold integrationdom.ScopeHoldChange) (*time.Time, bool, error)
	SaveStatus(ctx context.Context, i *integrationdom.Integration) error
	// ReleaseScope clears the hold, only while it still is the one given;
	// false: it is not.
	ReleaseScope(ctx context.Context, tenantID, id shared.ID, held time.Time) (bool, error)
}

// SetConnectorScope wires who may let a connector add to the scope. Without
// it every caller counts as one who sees only part of the assets.
func (s *IntegrationService) SetConnectorScope(a AssetAccess, m ConnectorManagers, st ConnectorStore) {
	s.assetAccess, s.connectorManagers, s.connectors = a, m, st
}

// SeesAllAssets reports whether the caller may confirm a connector.
func (s *IntegrationService) SeesAllAssets(ctx context.Context, tenantID shared.ID) (bool, error) {
	if s.assetAccess == nil {
		return false, nil
	}
	return s.assetAccess.SeesAllAssets(ctx, tenantID.String())
}

// maxNamedConfirmers bounds the names shown on a held connector.
const maxNamedConfirmers = 5

// ConnectorConfirmers names people who can confirm a held connector: they
// manage connectors and see every asset. Owners first, at most five.
func (s *IntegrationService) ConnectorConfirmers(ctx context.Context, tenantID shared.ID) ([]string, error) {
	if s.assetAccess == nil || s.connectorManagers == nil {
		return nil, nil
	}
	all, err := s.connectorManagers.ConnectorManagers(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list connector managers: %w", err)
	}
	able, err := s.assetAccess.FullAccessAmong(ctx, tenantID, all, maxNamedConfirmers)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(able))
	for _, a := range able {
		if a.Name != "" {
			names = append(names, a.Name)
		}
	}
	return names, nil
}

// saveUpdate stores a person's change. A connector's is stored only over the
// settings it was decided on, together with what it does to the hold: a caller
// who sees only part of the assets and changes what the connector syncs holds
// it, one who sees all assets decides it with that.
func (s *IntegrationService) saveUpdate(ctx context.Context, intg *integrationdom.Integration,
	before integrationdom.ConnectorSettings, credentials *string) error {
	if intg.Provider() != integrationdom.ProviderTenable || s.connectors == nil {
		if err := s.repo.Update(ctx, intg); err != nil {
			return fmt.Errorf("update integration: %w", err)
		}
		return nil
	}
	hold := integrationdom.ScopeHoldKeep
	if credentials != nil || intg.BaseURL() != before.BaseURL || !sameReach(before.Config, intg.Config()) {
		all, err := s.SeesAllAssets(ctx, intg.TenantID())
		if err != nil {
			return fmt.Errorf("connector access: %w", err)
		}
		hold = integrationdom.ScopeHoldSet
		if all {
			hold = integrationdom.ScopeHoldRelease
		}
	}
	held, ok, err := s.connectors.SaveConnectorSettings(ctx, intg, before, hold)
	if err != nil {
		return err
	}
	if !ok {
		return ErrConnectorChanged
	}
	intg.SetScopeHeldAt(held)
	return nil
}

// saveStatus stores an integration turned on or off.
func (s *IntegrationService) saveStatus(ctx context.Context, intg *integrationdom.Integration) error {
	if intg.Provider() == integrationdom.ProviderTenable && s.connectors != nil {
		return s.connectors.SaveStatus(ctx, intg)
	}
	return s.repo.Update(ctx, intg)
}

// ConfirmConnectorScope lets a held connector add what it syncs to the scope
// again. held is the mark the caller saw: a connector changed since then is
// not confirmed.
func (s *IntegrationService) ConfirmConnectorScope(ctx context.Context, tenantID, id shared.ID, held time.Time) (*integrationdom.Integration, error) {
	intg, err := s.repo.GetByTenantAndID(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if intg.Provider() != integrationdom.ProviderTenable {
		return nil, integrationdom.ErrIntegrationNotFound
	}
	all, err := s.SeesAllAssets(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("connector access: %w", err)
	}
	if !all {
		return nil, ErrConnectorNeedsFullAccess
	}
	if at := intg.ScopeHeldAt(); at == nil || !at.Equal(held) || s.connectors == nil {
		return nil, ErrConnectorChanged
	}
	ok, err := s.connectors.ReleaseScope(ctx, tenantID, id, held)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrConnectorChanged
	}
	intg.SetScopeHeldAt(nil)
	return intg, nil
}

// sameReach reports whether two connector configs sync the same things. How
// often a full sync runs does not matter, and turning "assets are in scope"
// off only narrows; every other difference counts.
func sameReach(before, after map[string]any) bool {
	b, a := reachOf(before), reachOf(after)
	if a["assets_in_scope"] == false {
		b["assets_in_scope"] = false
	}
	bj, berr := json.Marshal(b)
	aj, aerr := json.Marshal(a)
	return berr == nil && aerr == nil && bytes.Equal(bj, aj)
}

func reachOf(cfg map[string]any) map[string]any {
	out := maps.Clone(cfg)
	if out == nil {
		out = map[string]any{}
	}
	delete(out, "full_sync_days")
	if out["assets_in_scope"] != false {
		out["assets_in_scope"] = true
	}
	return out
}
