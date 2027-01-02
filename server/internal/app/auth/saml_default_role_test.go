package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A SAML provider may give newcomers Viewer (the default), Remediator or Member;
// a role that assigns work to others or administers is refused on save.
func TestSAMLDefaultRole(t *testing.T) {
	tn := newTenantForSAML(t, "acme")
	svc := NewSAMLService(newFakeSAMLRepo(), multiTenantRepo{byID: map[shared.ID]*tenantdom.Tenant{tn.ID(): tn}},
		&SSOService{logger: logger.NewNop()}, logger.NewNop())
	cert := genTestCertPEM(t)
	for in, want := range map[string]string{"": "viewer", "viewer": "viewer", "Fixer": "fixer", "member": "member", "fix_lead": "", "admin": "", "owner": ""} {
		p, err := svc.BuildConfig(context.Background(), tn.ID(), SAMLConfigInput{IDPEntityID: "https://idp", IDPSSOURL: "https://idp/sso",
			IDPCertificate: cert, DefaultRole: in})
		if want == "" {
			if !errors.Is(err, shared.ErrValidation) {
				t.Errorf("default role %q: %v, want refused", in, err)
			}
			continue
		}
		if err != nil || p.DefaultRole() != want {
			t.Errorf("default role %q = %v (%v), want %s", in, p, err, want)
		}
	}
}
