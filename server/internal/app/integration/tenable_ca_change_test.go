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

// The CA decides which server the stored keys are handed to: someone who
// can change it, and can stand between the connector and Tenable.sc, would
// receive them. A changed CA needs the keys again, as a changed host does.

const (
	testCAOne = "-----BEGIN CERTIFICATE-----\none\n-----END CERTIFICATE-----"
	testCATwo = "-----BEGIN CERTIFICATE-----\ntwo\n-----END CERTIFICATE-----"
)

type tenantUpdateRepo struct{ updateRepo }

func (r *tenantUpdateRepo) GetByTenantAndID(context.Context, shared.ID, shared.ID) (*integrationdom.Integration, error) {
	return r.intg, nil
}

func tenableOnPlatform(ca string) *integrationdom.Integration {
	intg := integrationdom.NewIntegration(shared.NewID(), shared.NewID(), "sc",
		integrationdom.CategorySecurity, integrationdom.ProviderTenable, integrationdom.AuthTypeAPIKey)
	intg.SetBaseURL("https://sc.corp.example")
	intg.SetCredentials("access:secret")
	cfg := map[string]any{"execution_mode": "sensor", "engine": "tenable_sc", "placement": "platform"}
	if ca != "" {
		cfg["ca_pem"] = ca
	}
	intg.SetConfig(cfg)
	return intg
}

func TestTenableUpdate_CAChangeNeedsTheKeysAgain(t *testing.T) {
	cases := map[string]struct {
		before string
		update map[string]any
		keys   string
		refuse bool
	}{
		"another CA":          {testCAOne, map[string]any{"ca_pem": testCATwo}, "", true},
		"a CA added":          {"", map[string]any{"ca_pem": testCATwo}, "", true},
		"the CA removed":      {testCAOne, map[string]any{"ca_pem": ""}, "", true},
		"the CA set to null":  {testCAOne, map[string]any{"ca_pem": nil}, "", true},
		"empty keys":          {testCAOne, map[string]any{"ca_pem": testCATwo}, "empty", true},
		"the same CA":         {testCAOne, map[string]any{"ca_pem": testCAOne + "\n"}, "", false},
		"CA not sent":         {testCAOne, map[string]any{"allow_scans": true}, "", false},
		"another CA and keys": {testCAOne, map[string]any{"ca_pem": testCATwo}, "new:keys", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			intg := tenableOnPlatform(tc.before)
			repo := &tenantUpdateRepo{updateRepo{intg: intg}}
			svc := NewIntegrationService(repo, nil, crypto.NewNoOpEncryptor(), logger.NewNop())
			in := UpdateIntegrationInput{Config: tc.update}
			if tc.keys != "" {
				keys := tc.keys
				if keys == "empty" {
					keys = ""
				}
				in.Credentials = &keys
			}
			_, err := svc.UpdateIntegration(context.Background(), intg.ID().String(), intg.TenantID().String(), in)
			if !tc.refuse {
				if err != nil {
					t.Fatalf("update refused: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrCredentialsRequiredForNewCA) || !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("err = %v, want ErrCredentialsRequiredForNewCA", err)
			}
			if repo.updated || intg.CredentialsEncrypted() != "access:secret" {
				t.Fatal("a refused update changed the integration")
			}
		})
	}
}
