package handler

import (
	"testing"

	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// noSecrets is what an answer loads in an organization without leaked secrets.
func noSecrets(t *testing.T, findings ...*vulnerability.Finding) codeview.Hidden {
	t.Helper()
	return codeviewtest.Loaded(t, nil, findings...)
}

// placeless is a finding that quotes no file, and the code read through it.
func placeless(t *testing.T) (*vulnerability.Finding, codeview.Hidden, codeview.Reader) {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "tool", vulnerability.SeverityHigh, "m")
	if err != nil {
		t.Fatal(err)
	}
	h := noSecrets(t, f)
	return f, h, codeview.For(f, h)
}
