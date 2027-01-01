// Package codeviewtest gives tests the code of findings as a reader of an
// organization with a given set of leaked secrets sees it.
package codeviewtest

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Places holds the leaked secrets of a test. Err makes every read fail.
type Places struct {
	List []codeview.Place
	Err  error
}

// SecretPlaces implements codeview.Places.
func (p Places) SecretPlaces(context.Context, shared.ID, []codeview.File) ([]codeview.Place, error) {
	return p.List, p.Err
}

// Loaded is what codeview.Load gives for the findings when nothing but the
// named places hold a leaked secret.
func Loaded(t testing.TB, places []codeview.Place, findings ...*vulnerability.Finding) codeview.Hidden {
	t.Helper()
	h, err := codeview.Load(context.Background(), Places{List: places}, findings)
	if err != nil {
		t.Fatalf("load the places of leaked secrets: %v", err)
	}
	return h
}
