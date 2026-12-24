package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/jobsign"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// rateRepo is boundRepo that also records the withheld code of a command.
type rateRepo struct {
	boundRepo
	withheld map[shared.ID]string
}

func (r *rateRepo) RecordWithheld(_ context.Context, _ shared.ID, reasons map[shared.ID]string) error {
	if r.withheld == nil {
		r.withheld = map[shared.ID]string{}
	}
	for id, code := range reasons {
		r.withheld[id] = code
	}
	return nil
}

// rateSigner refuses with 429 (the signer's rate ceiling) for the organization
// in limited, and signs for any other. calls counts the questions asked.
type rateSigner struct {
	limited string
	reason  string
	calls   *int
}

func (r rateSigner) SignJob(_ context.Context, st jobsign.Statement) (json.RawMessage, error) {
	*r.calls++
	if st.TenantID == r.limited {
		return nil, fmt.Errorf("%w: %w", ErrJobRefused, &jobsign.RefusalError{Status: 429, Reason: r.reason, Detail: "ceiling reached"})
	}
	return json.RawMessage(`{}`), nil
}

// The signer's rate ceiling is not about the job. A job that is refused for it
// goes back free, again and again, and is never failed by the bound; the
// breaker stays closed; the withheld code says why it waits.
func TestSignerRate_RefusalTakesTheJobBackFreeAndNeverFailsIt(t *testing.T) {
	ctx := context.Background()
	tenant := shared.NewID()
	a := breakerCmd(t, tenant)
	repo := &rateRepo{boundRepo: boundRepo{cmds: map[shared.ID]*commanddom.Command{a.ID: a}}}
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	calls := 0
	s := &Service{repo: repo, logger: logger.NewNop(), now: func() time.Time { return now },
		jobs: rateSigner{limited: tenant.String(), reason: "tenant_rate_limited", calls: &calls}}
	sensor := shared.NewID().String()

	for range 30 {
		if out := s.signClaimed(ctx, tenant, sensor, []*commanddom.Command{a}, nil); len(out) != 0 {
			t.Fatalf("handed out %d jobs the signer refused", len(out))
		}
		now = now.Add(2 * time.Second) // the pause is over
	}
	if len(repo.failed) != 0 {
		t.Fatalf("a rate refusal failed the job: %v %v", repo.failed, repo.msgs)
	}
	if len(repo.counted) != 0 || len(repo.platform) != 30 {
		t.Fatalf("take-backs: counted %d, free %d, want 0 and 30", len(repo.counted), len(repo.platform))
	}
	if err := s.signerHeld(); err != nil {
		t.Fatalf("a rate refusal opened the breaker: %v", err)
	}
	if got := repo.withheld[a.ID]; got != "signer_rate_limited" {
		t.Fatalf("withheld code %q, want signer_rate_limited", got)
	}
}

// Once the ceiling is reached, the rest of the claim is not put to the signer:
// asking again only spends the ceiling.
func TestSignerRate_TheRestOfTheClaimIsNotAskedAgain(t *testing.T) {
	ctx := context.Background()
	tenant := shared.NewID()
	var cmds []*commanddom.Command
	for range 5 {
		cmds = append(cmds, breakerCmd(t, tenant))
	}
	repo := &rateRepo{}
	calls := 0
	s := &Service{repo: repo, logger: logger.NewNop(), now: time.Now,
		jobs: rateSigner{limited: tenant.String(), reason: "tenant_rate_limited", calls: &calls}}
	s.signClaimed(ctx, tenant, shared.NewID().String(), cmds, nil)
	if calls != 1 {
		t.Fatalf("the signer was asked %d times, want once", calls)
	}
	if len(repo.platform) != 5 || len(repo.counted) != 0 {
		t.Fatalf("take-backs: free %d, counted %d, want 5 and 0", len(repo.platform), len(repo.counted))
	}
}

// One organization's ceiling pauses that organization only, for a moment:
// another organization is served, and the first is served after the pause.
func TestSignerRate_OnlyTheLimitedOrganizationWaits(t *testing.T) {
	ctx := context.Background()
	orgA, orgB := shared.NewID(), shared.NewID()
	a, b := breakerCmd(t, orgA), breakerCmd(t, orgB)
	repo := &rateRepo{}
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	calls := 0
	s := &Service{repo: repo, logger: logger.NewNop(), now: func() time.Time { return now },
		jobs: rateSigner{limited: orgA.String(), reason: "tenant_rate_limited", calls: &calls}}
	sensor := shared.NewID().String()

	s.signClaimed(ctx, orgA, sensor, []*commanddom.Command{a}, nil)
	var held *SignerUnavailableError
	if err := s.rateHeld(orgA, sensor); !errors.As(err, &held) || held.RetryAfter != time.Second || !held.RateLimited {
		t.Fatalf("organization A after the refusal: %v, want held for 1s because of the rate", err)
	}
	if err := s.rateHeld(orgB, sensor); err != nil {
		t.Fatalf("organization B is held: %v", err)
	}
	if err := s.signerHeld(); err != nil {
		t.Fatalf("the breaker is open: %v", err)
	}
	if out := s.signClaimed(ctx, orgB, sensor, []*commanddom.Command{b}, nil); len(out) != 1 {
		t.Fatalf("organization B got %d jobs, want 1", len(out))
	}
	now = now.Add(time.Second)
	if err := s.rateHeld(orgA, sensor); err != nil {
		t.Fatalf("organization A still held after the pause: %v", err)
	}
}

// A sensor's own ceiling pauses that sensor, not the organization's others.
func TestSignerRate_ASensorCeilingPausesThatSensorOnly(t *testing.T) {
	ctx := context.Background()
	tenant := shared.NewID()
	a := breakerCmd(t, tenant)
	repo := &rateRepo{}
	calls := 0
	s := &Service{repo: repo, logger: logger.NewNop(), now: time.Now,
		jobs: rateSigner{limited: tenant.String(), reason: "sensor_rate_limited", calls: &calls}}
	busy, other := shared.NewID().String(), shared.NewID().String()
	s.signClaimed(ctx, tenant, busy, []*commanddom.Command{a}, nil)
	if s.rateHeld(tenant, busy) == nil {
		t.Fatal("the sensor that reached its ceiling is not paused")
	}
	if err := s.rateHeld(tenant, other); err != nil {
		t.Fatalf("another sensor of the organization is paused: %v", err)
	}
}

// The claim of a paused organization answers an empty list with Retry-After
// before it touches the queue; another organization's claim goes on.
func TestSignerRate_ThePausedOrganizationsClaimIsHeldBeforeTheQueue(t *testing.T) {
	ctx := context.Background()
	orgA, orgB := shared.NewID(), shared.NewID()
	a := breakerCmd(t, orgA)
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	calls := 0
	s := &Service{repo: failingCountRepo{}, logger: logger.NewNop(), now: func() time.Time { return now },
		jobs: rateSigner{limited: orgA.String(), reason: "tenant_rate_limited", calls: &calls}}
	sensor := shared.NewID()
	s.signClaimed(ctx, orgA, sensor.String(), []*commanddom.Command{a}, nil)

	var held *SignerUnavailableError
	if _, err := s.Claim(ctx, ClaimInput{TenantID: orgA.String(), SensorID: sensor.String()}); !errors.As(err, &held) || !held.RateLimited {
		t.Fatalf("organization A's claim: %v, want held for the rate", err)
	}
	if _, err := s.Claim(ctx, ClaimInput{TenantID: orgB.String(), SensorID: sensor.String()}); err == nil || errors.As(err, &held) {
		t.Fatalf("organization B's claim: %v, want it to go on (the read failure)", err)
	}
}
