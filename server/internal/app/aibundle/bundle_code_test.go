package aibundle

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// SECURITY: a model reads code without its credentials.
func TestBuild_StoredCodeIsMaskedAgain(t *testing.T) {
	tenantID := shared.NewID()
	f := newFinding(t, tenantID, vulnerability.FindingSourceIaC)
	f.SetLocation("deploy/app.yaml", 3, 3, 0, 0)
	f.SetSnippet("replicas: 3\ndb_password: example-value-1")
	b, err := NewBuilder(nil).Build(context.Background(), Input{TenantID: tenantID, Finding: f, Ceiling: aipolicy.ClassRestricted,
		Policy: aimask.FullPolicy(), RunKey: key(t), Hidden: codeviewtest.Loaded(t, nil, f)})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.Text, "example-value-1") || !strings.Contains(b.Text, "replicas: 3") {
		t.Fatalf("sent: %s", b.Text)
	}
}
