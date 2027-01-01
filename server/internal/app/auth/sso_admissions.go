package auth

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/verifieddomain"
)

// What a connection that is about to be turned on would admit, answered by the
// same rules sign-in applies
// (server/docs/specs/organization-sign-in-own-provider.md).

// domainLister lists the domains of an organization. A verifier that cannot
// list them names nobody new, and the connection then admits nobody by itself.
type domainLister interface {
	List(ctx context.Context, tenantID shared.ID) ([]*verifieddomain.VerifiedDomain, error)
}

// NewPeople returns the domains whose people would get in without being
// invited once the connection is on, and the widest role they would get.
// workspaceDomain, when set, is the only domain the provider can vouch for.
// replaced is the connection being changed: it keeps who it admits.
func (s *SSOService) NewPeople(ctx context.Context, tenantID shared.ID, replaced *ssodraft.Replaced, workspaceDomain string) ([]string, string, error) {
	if replaced != nil && !replaced.AutoProvision {
		return nil, "", nil
	}
	lister, ok := s.domainVerifier.(domainLister)
	if !ok {
		return nil, "", nil
	}
	t, err := s.tenantRepo.GetByID(ctx, tenantID)
	if err != nil {
		return nil, "", fmt.Errorf("read the organization: %w", err)
	}
	rows, err := lister.List(ctx, tenantID)
	if err != nil {
		return nil, "", fmt.Errorf("list the organization's domains: %w", err)
	}
	only := strings.ToLower(strings.TrimSpace(workspaceDomain))
	rp := &resolvedProvider{autoProvision: true}
	providerRole := ""
	if replaced != nil {
		rp.allowedDomains, providerRole = replaced.Domains, replaced.Role
	}
	var domains []string
	widest := -1
	for _, vd := range rows {
		domain := strings.ToLower(vd.Domain())
		if vd.TenantID() != tenantID || !vd.AdmitsSSO() || (only != "" && domain != only) {
			continue
		}
		email := "someone@" + domain
		if !s.jitProvisioningAllowed(ctx, t, rp, email) {
			continue
		}
		domains = append(domains, domain)
		widest = max(widest, slices.Index(tenantdom.JITRoles, s.jitRoleFor(ctx, t, email, providerRole)))
	}
	if len(domains) == 0 {
		return nil, "", nil
	}
	slices.Sort(domains)
	return domains, string(tenantdom.JITRoles[widest]), nil
}

// SameWorkspace reports whether a Google Workspace domain is one the replaced
// connection lets in.
func (s *SSOService) SameWorkspace(ctx context.Context, tenantID shared.ID, replaced *ssodraft.Replaced, workspaceDomain string) (bool, error) {
	t, err := s.tenantRepo.GetByID(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("read the organization: %w", err)
	}
	rp := &resolvedProvider{allowedDomains: replaced.Domains}
	return s.googleWorkspaceDomainRefusal(ctx, t, rp, workspaceDomain) == "", nil
}

// RoomForConnection refuses a new connection at the organization's limit.
func (s *SSOService) RoomForConnection(ctx context.Context, tenantID shared.ID) error {
	return s.requireRoomForConnection(ctx, tenantID)
}
