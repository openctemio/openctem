package handler

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeNames struct {
	in  []string
	run []string
	n   int
	err error
}

func (f *fakeNames) AssetNamesInScope(_ context.Context, _, _ shared.ID, names []string) ([]string, error) {
	f.n++
	var out []string
	for _, n := range names {
		if slices.Contains(f.in, n) {
			out = append(out, n)
		}
	}
	return out, f.err
}

func (f *fakeNames) RunTargets(context.Context, shared.ID, shared.ID, *shared.ID, int) ([]string, error) {
	return f.run, f.err
}

func (f *fakeNames) GroupsInScope(context.Context, shared.ID, shared.ID, []string) (bool, error) {
	return false, f.err
}

type fakeReaderScope struct{ scope *shared.DataScope }

func (f fakeReaderScope) Resolve(context.Context, shared.ID) (*shared.DataScope, error) {
	return f.scope, nil
}

func limitedNames(f *fakeNames) (*ReaderNames, shared.ID) {
	person := shared.NewID()
	return NewReaderNames(fakeReaderScope{&shared.DataScope{UserID: person}}, f), person
}

// Targets of somebody else's scan the person was not shown stay in the scan
// when they save the ones they were shown.
func TestReaderNames_SavingKeepsHiddenTargets(t *testing.T) {
	n, person := limitedNames(&fakeNames{in: []string{"a.example.com"}})
	other := shared.NewID()
	stored := &scan.Scan{CreatedBy: &other, Targets: []string{"a.example.com", "b.example.com"}}
	get := func(context.Context, string, string) (*scan.Scan, error) { return stored, nil }
	g, err := n.guardScan(t.Context(), shared.NewID().String(), "x", get)
	if err != nil || g == nil {
		t.Fatalf("guard = %v, %v", g, err)
	}
	got, err := g.keepHidden(t.Context(), []string{"c.example.com"})
	if err != nil || !slices.Equal(got, []string{"c.example.com", "b.example.com"}) {
		t.Errorf("saved targets = %v, %v: want the sent one and the hidden one", got, err)
	}
	stored.CreatedBy = &person
	if g, err := n.guardScan(t.Context(), shared.NewID().String(), "x", get); g != nil || err != nil {
		t.Errorf("own scan is guarded: %v, %v", g, err)
	}
}

// A refusal keeps its code and kind, and loses the text that names targets.
func TestReaderNames_RefusalsNameNothing(t *testing.T) {
	refused := shared.NewDomainError("TARGET_OUT_OF_SCOPE", "You may not scan b.example.com", shared.ErrValidation).
		WithDetails(map[string]any{"refused": []string{"b.example.com"}})
	never := &scanapp.NeverOpensError{Targets: []string{"b.example.com"}, Sources: []string{"nights"}}
	for _, err := range []error{refused, never} {
		got := withoutNames(err)
		var de *shared.DomainError
		if !errors.As(got, &de) || de.Details != nil || strings.Contains(got.Error(), "b.example.com") {
			t.Errorf("refusal %v still names the target: %v", err, got)
		}
		for _, kind := range []error{shared.ErrValidation, shared.ErrConflict} {
			if errors.Is(err, kind) != errors.Is(got, kind) {
				t.Errorf("%v changed its kind", err)
			}
		}
		if text := textWithoutNames(refused.Error()); strings.Contains(text, "b.example.com") || !strings.HasPrefix(text, "TARGET_OUT_OF_SCOPE: ") {
			t.Errorf("bulk text = %q", text)
		}
	}
	plain := shared.NewDomainError("VALIDATION", "invalid cron", shared.ErrValidation)
	if got := withoutNames(plain); !errors.Is(got, plain) {
		t.Errorf("a plain input error changed: %v", got)
	}
}

// The filter fails closed: an error of the check is an error of the read.
func TestReaderNames_FailsClosed(t *testing.T) {
	n, _ := limitedNames(&fakeNames{err: errors.New("down")})
	tenant := shared.NewID().String()
	run := &RunResponse{ID: shared.NewID().String(), Dispatch: &RunDispatchResponse{UncoveredTargets: []RunUncoveredTarget{{Target: "b.example.com"}}}}
	if err := n.forRun(t.Context(), tenant, run); err == nil {
		t.Error("a failed check was read as no limit")
	}
}
