package ownersso

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
)

type oneAdmission struct{}

func (oneAdmission) NewPeople(context.Context, shared.ID, *ssodraft.Replaced, string) ([]string, string, error) {
	return []string{"example.com"}, "member", nil
}

func (oneAdmission) SameWorkspace(context.Context, shared.ID, *ssodraft.Replaced, string) (bool, error) {
	return true, nil
}

func (oneAdmission) RoomForConnection(context.Context, shared.ID) error { return nil }

// Inside the transaction only the answers already given are repeated: another
// question is a change.
func TestAnswers_OnlyRepeatsWhatWasAsked(t *testing.T) {
	ctx, tenant := context.Background(), shared.NewID()
	replaced := &ssodraft.Replaced{Role: "member", Domains: []string{"example.com"}}
	a := &answers{from: oneAdmission{}, given: map[string]answer{}}
	if _, _, err := a.NewPeople(ctx, tenant, replaced, ""); err != nil {
		t.Fatal(err)
	}
	a.from = nil
	if domains, role, err := a.NewPeople(ctx, tenant, replaced, ""); err != nil || role != "member" || len(domains) != 1 {
		t.Fatalf("the same question: %v %q %v", domains, role, err)
	}
	changed := *replaced
	changed.AutoProvision = true
	if _, _, err := a.NewPeople(ctx, tenant, &changed, ""); !errors.Is(err, ssodraft.ErrChanged) {
		t.Fatalf("a changed connection: %v", err)
	}
	if _, _, err := a.NewPeople(ctx, shared.NewID(), replaced, ""); !errors.Is(err, ssodraft.ErrChanged) {
		t.Fatalf("another organization: %v", err)
	}
	if _, err := a.SameWorkspace(ctx, tenant, replaced, "example.com"); !errors.Is(err, ssodraft.ErrChanged) {
		t.Fatalf("a workspace not asked: %v", err)
	}
	if err := a.RoomForConnection(ctx, tenant); !errors.Is(err, ssodraft.ErrChanged) {
		t.Fatalf("room not asked: %v", err)
	}
}
