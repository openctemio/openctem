package aibundle

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestBundle_LinkBesideASecret(t *testing.T) {
	for name, policy := range map[string]aimask.Policy{"full": aimask.FullPolicy(), "real data": aimask.RealPolicy(false)} {
		t.Run(name, func(t *testing.T) {
			bundle := func(text string) string {
				tenantID := shared.NewID()
				f := newFinding(t, tenantID, vulnerability.FindingSourceDAST)
				f.SetDescription(text)
				b, err := NewBuilder(nil).Build(context.Background(), Input{TenantID: tenantID, Finding: f, Ceiling: aipolicy.ClassInternal, Policy: policy, RunKey: key(t)})
				if err != nil {
					t.Fatal(err)
				}
				return b.Text
			}
			linksample.Check(t, bundle)
			linksample.CheckUnseen(t, bundle)
		})
	}
}
