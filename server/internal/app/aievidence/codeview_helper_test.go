package aievidence

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// composeSeen is compose where no file holds a leaked secret.
func composeSeen(t testing.TB, f *vulnerability.Finding, rec evidencedom.ForAI, ceiling aipolicy.Class, hosts []string, personal bool) Evidence {
	t.Helper()
	findings := []*vulnerability.Finding{f}
	leaks, err := codeview.Load(context.Background(), codeviewtest.Places{}, findings,
		quotedFiles(findings, map[shared.ID]evidencedom.ForAI{f.ID(): rec})...)
	if err != nil {
		t.Fatalf("load the places of leaked secrets: %v", err)
	}
	return compose(f, rec, ceiling, hosts, personal, leaks)
}
