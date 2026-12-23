package command

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/jobsign"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// pickySigner fails the statements that name one target, with an error of a
// kind nobody classified, and signs the rest.
type pickySigner struct{ target string }

func (p pickySigner) SignJob(_ context.Context, st jobsign.Statement) (json.RawMessage, error) {
	for _, t := range st.Targets {
		if t == p.target {
			return nil, errors.New("a signing error of an unknown kind")
		}
	}
	return json.RawMessage(`{}`), nil
}

func targetCmd(t *testing.T, tenant shared.ID, target string) *commanddom.Command {
	t.Helper()
	c, err := commanddom.NewCommand(tenant, commanddom.CommandTypeScan, commanddom.CommandPriorityNormal,
		json.RawMessage(`{"scanner":"nuclei","targets":["`+target+`"]}`))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A shared claim holds the jobs of several organizations and signs them one
// organization after the other. A job that fails to sign in one organization
// is taken back on its own: the other jobs of its organization are signed, and
// so are those of every other organization in the same claim, whichever comes
// first.
func TestSharedClaim_OrganizationsAreSignedSeparately(t *testing.T) {
	for _, badFirst := range []bool{true, false} {
		a, b := shared.NewID(), shared.NewID()
		bad, goodA := targetCmd(t, a, "bad.example.com"), targetCmd(t, a, "a.example.com")
		b1, b2 := targetCmd(t, b, "b1.example.com"), targetCmd(t, b, "b2.example.com")
		claimed := []*commanddom.Command{bad, goodA, b1, b2}
		if !badFirst {
			claimed = []*commanddom.Command{b1, b2, bad, goodA}
		}
		repo := &boundRepo{cmds: map[shared.ID]*commanddom.Command{}}
		s := &Service{repo: repo, jobs: pickySigner{target: "bad.example.com"}, logger: logger.NewNop(), now: time.Now}
		sensor := shared.NewID().String()

		// The tail of ClaimShared: signed per organization.
		order, groups := byTenant(claimed)
		signed := map[shared.ID]bool{}
		for _, tenant := range order {
			for _, c := range s.signClaimed(context.Background(), tenant, sensor, groups[tenant], nil) {
				signed[c.ID] = true
			}
		}
		if signed[bad.ID] {
			t.Fatalf("badFirst=%v: the job that fails to sign was handed out", badFirst)
		}
		for name, c := range map[string]*commanddom.Command{"the other job of its organization": goodA, "first job of the other organization": b1, "second job of the other organization": b2} {
			if !signed[c.ID] {
				t.Errorf("badFirst=%v: %s was not signed", badFirst, name)
			}
		}
		back := append(append([]shared.ID{}, repo.counted...), repo.platform...)
		if len(back) != 1 || back[0] != bad.ID {
			t.Errorf("badFirst=%v: taken back %v, want only the job that failed", badFirst, back)
		}
	}
}
