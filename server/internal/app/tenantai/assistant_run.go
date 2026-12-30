package tenantai

// What one assistant answer needs from the organization's AI settings: its
// provider and its masking policy (docs/architecture/ai-assistant.md).

import (
	"context"
	"crypto/rand"
	"fmt"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// TenantProviderFactory builds an organization's provider (*llm.Factory).
type TenantProviderFactory interface {
	CreateProviderForTenant(tenantID string, aiSettings tenant.AISettings) (llm.Provider, error)
}

// SetTenantProviders wires the provider the assistant answers with.
func (s *Service) SetTenantProviders(f TenantProviderFactory) { s.providers = f }

// AssistantProvider builds the provider the organization chose and where
// its requests go. It never falls back from an own
// provider to the platform's: the organization chose where its data goes.
func (s *Service) AssistantProvider(ctx context.Context, tenantID string) (llm.Provider, tenant.AIConnection, error) {
	if s.providers == nil {
		return nil, tenant.AIConnection{}, llm.ErrProviderNotConfigured
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, tenant.AIConnection{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	a, err := s.repo.Get(ctx, tid, s.autoTriageDefaults())
	if err != nil {
		return nil, tenant.AIConnection{}, err
	}
	// The mark of the platform's model: the provider checks it again before each call.
	a = s.withPlatform(ctx, a)
	// The effective mode: disabled until an administrator opted in.
	a.Mode = a.EffectiveMode()
	if a.Mode == tenant.AIModeBYOK && !s.ownAllowed(ctx) {
		return nil, tenant.AIConnection{}, fmt.Errorf("%w: own AI providers are not allowed on this platform", llm.ErrProviderNotConfigured)
	}
	p, err := s.providers.CreateProviderForTenant(tenantID, a)
	if err != nil {
		return nil, tenant.AIConnection{}, err
	}
	return p, a.Connection(), nil
}

// RunMasker returns the masker of one assistant answer: a fresh random key,
// the organization's policy and its own name seeded. The mapping lives in
// memory for that answer only. A failed lookup is an error: the caller sends
// nothing (fail closed).
func (s *MaskingService) RunMasker(ctx context.Context, tenantID shared.ID) (*aimask.Masker, error) {
	policy, err := s.repo.GetMasking(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	key := make([]byte, aimask.KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("masking key: %w", err)
	}
	m, err := aimask.New(key, policy.MaskerPolicy())
	if err != nil {
		return nil, err
	}
	if s.tenants != nil {
		t, err := s.tenants.GetByID(ctx, tenantID)
		if err != nil || t == nil {
			return nil, fmt.Errorf("masking: organization name unavailable: %w", errOrMissing(err))
		}
		m.Seed(aimask.ClassOrg, t.Name())
	}
	return m, nil
}
