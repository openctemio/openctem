package aiknowledge

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type secondSwitch struct{ on bool }

func (s secondSwitch) HighRiskSecondApprover(context.Context, shared.ID) bool { return s.on }

// The author approves their own knowledge unless the organization asks for
// a second person; without the switch wired a second person approves (fail
// closed).
func TestSecondPersonRequired(t *testing.T) {
	ctx, tenant := context.Background(), shared.NewID()
	s := &Service{}
	if !s.secondPersonRequired(ctx, tenant) {
		t.Fatal("no switch wired: want a second person")
	}
	s.SetSecondApproverPolicy(secondSwitch{on: false})
	if s.secondPersonRequired(ctx, tenant) {
		t.Fatal("switch off (default): the author may approve")
	}
	s.SetSecondApproverPolicy(secondSwitch{on: true})
	if !s.secondPersonRequired(ctx, tenant) {
		t.Fatal("switch on: want a second person")
	}
}
