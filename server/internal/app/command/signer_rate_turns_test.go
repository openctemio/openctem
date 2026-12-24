package command

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/jobsign"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func turnsCmd(t *testing.T, tenant shared.ID, target string) *commanddom.Command {
	t.Helper()
	c, err := commanddom.NewCommand(tenant, commanddom.CommandTypeScan, commanddom.CommandPriorityNormal,
		json.RawMessage(`{"scanner":"nuclei","targets":["`+target+`"]}`))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// ceilingSigner signs the first n statements and refuses the rest with the
// sensor's ceiling.
type ceilingSigner struct {
	n     int
	asked *int
}

func (c ceilingSigner) SignJob(context.Context, jobsign.Statement) (json.RawMessage, error) {
	*c.asked++
	if *c.asked > c.n {
		return nil, fmt.Errorf("%w: %w", ErrJobRefused, &jobsign.RefusalError{Status: 429, Reason: "sensor_rate_limited", Detail: "ceiling reached"})
	}
	return json.RawMessage(`{}`), nil
}

// The organization that is first in a shared claim must not use up the
// signer's ceiling for the sensor before the others are asked: the
// organizations are signed in turns, one command of each and then the next
// round. With room for four statements, two organizations with six commands
// each get two each, whichever is first.
func TestSharedClaim_OrganizationsAreSignedInTurns(t *testing.T) {
	for _, firstIsA := range []bool{true, false} {
		a, b := shared.NewID(), shared.NewID()
		var cmdsA, cmdsB, claimed []*commanddom.Command
		for i := range 6 {
			cmdsA = append(cmdsA, turnsCmd(t, a, fmt.Sprintf("a%d.example.com", i)))
			cmdsB = append(cmdsB, turnsCmd(t, b, fmt.Sprintf("b%d.example.com", i)))
		}
		if firstIsA {
			claimed = append(append(claimed, cmdsA...), cmdsB...)
		} else {
			claimed = append(append(claimed, cmdsB...), cmdsA...)
		}
		asked := 0
		repo := &rateRepo{boundRepo: boundRepo{cmds: map[shared.ID]*commanddom.Command{}}}
		now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
		s := &Service{repo: repo, logger: logger.NewNop(), now: func() time.Time { return now },
			jobs: ceilingSigner{n: 4, asked: &asked}}

		out := s.signSharedInTurns(context.Background(), shared.NewID().String(), claimed)

		got := map[shared.ID]int{}
		for _, c := range out {
			got[c.TenantID]++
		}
		if got[a] != 2 || got[b] != 2 {
			t.Errorf("firstIsA=%v: signed %d for A and %d for B, want 2 and 2", firstIsA, got[a], got[b])
		}
		if len(repo.counted) != 0 || len(repo.failed) != 0 {
			t.Errorf("firstIsA=%v: a ceiling refusal was counted or failed a job: %d counted, %d failed", firstIsA, len(repo.counted), len(repo.failed))
		}
		if asked != 5 {
			t.Errorf("firstIsA=%v: the signer was asked %d times, want 5 (4 signed, then the first refusal)", firstIsA, asked)
		}
	}
}
