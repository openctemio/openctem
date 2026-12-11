package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/crypto"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type orgTestRepo struct {
	integrationdom.Repository
	intg *integrationdom.Integration
}

func (r orgTestRepo) GetByID(context.Context, integrationdom.ID) (*integrationdom.Integration, error) {
	return r.intg, nil
}

type orgTestExt struct {
	integrationdom.SCMExtensionRepository
}

func (orgTestExt) GetByIntegrationID(context.Context, integrationdom.ID) (*integrationdom.SCMExtension, error) {
	return nil, integrationdom.ErrSCMExtensionNotFound
}

// An Azure DevOps connection stored without its organization cannot list
// repositories. Syncing it answers with the fix (a validation error the HTTP
// layer turns into a 400), never the provider's "organization is required"
// failing as a 500. Other providers do not need an organization.
func TestListSCMRepositories_AzureWithoutOrganizationIsAValidationError(t *testing.T) {
	tenant := shared.NewID()
	azure := integrationdom.NewIntegration(shared.NewID(), tenant, "corpus",
		integrationdom.CategorySCM, integrationdom.ProviderAzureDevOps, integrationdom.AuthTypeToken)
	s := NewIntegrationService(orgTestRepo{intg: azure}, orgTestExt{}, crypto.NewNoOpEncryptor(), logger.NewNop())

	_, err := s.ListSCMRepositories(context.Background(), IntegrationListReposInput{
		IntegrationID: azure.ID().String(), TenantID: tenant.String(), Page: 1, PerPage: 30,
	})
	if !errors.Is(err, ErrSCMOrganizationRequired) || !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("err = %v, want ErrSCMOrganizationRequired (a validation error)", err)
	}
	_, err = s.GetSCMRepository(context.Background(), GetSCMRepositoryInput{
		IntegrationID: azure.ID().String(), TenantID: tenant.String(), FullName: "p/r",
	})
	if !errors.Is(err, ErrSCMOrganizationRequired) {
		t.Fatalf("GetSCMRepository err = %v, want ErrSCMOrganizationRequired", err)
	}
}

func TestRequireSCMOrganization(t *testing.T) {
	if err := requireSCMOrganization(integrationdom.ProviderAzureDevOps, "  "); !errors.Is(err, ErrSCMOrganizationRequired) {
		t.Fatalf("blank Azure organization: %v", err)
	}
	if err := requireSCMOrganization(integrationdom.ProviderAzureDevOps, "contoso"); err != nil {
		t.Fatalf("Azure with an organization refused: %v", err)
	}
	for _, p := range []integrationdom.Provider{integrationdom.ProviderGitHub, integrationdom.ProviderGitLab, integrationdom.ProviderBitbucket} {
		if err := requireSCMOrganization(p, ""); err != nil {
			t.Fatalf("%s needs no organization: %v", p, err)
		}
	}
}
