package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/jobsign"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// downSigner never answers.
type downSigner struct{ calls *int }

func (d downSigner) SignJob(context.Context, jobsign.Statement) (json.RawMessage, error) {
	*d.calls++
	return nil, fmt.Errorf("signer: connection refused: %w", ErrSignerDown)
}

// unclaimRepo records the take-backs and whether they counted.
type unclaimRepo struct {
	commanddom.Repository
	counted, platform []shared.ID
}

func (r *unclaimRepo) UnclaimForSensor(_ context.Context, _, id shared.ID, _ string, _ bool) (bool, error) {
	r.counted = append(r.counted, id)
	return true, nil
}

func (r *unclaimRepo) UnclaimForPlatform(_ context.Context, _, id shared.ID, _ string, _ bool) (bool, error) {
	r.platform = append(r.platform, id)
	return true, nil
}

func breakerCmd(t *testing.T, tenant shared.ID) *commanddom.Command {
	t.Helper()
	c, err := commanddom.NewCommand(tenant, commanddom.CommandTypeScan, commanddom.CommandPriorityNormal,
		json.RawMessage(`{"scanner":"nuclei","targets":["app.example.com"]}`))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A signer that does not answer used to cost every claimed job a counted
// return to the queue on every poll, until the jobs failed with "max
// re-queues exceeded". Now the jobs go back uncounted, the signer is asked
// once per claim, and the next claims hold (Retry-After) for a backoff that
// grows while it stays down and resets once it signs again.
func TestSignerBreaker_HoldsClaimsAndChargesNothing(t *testing.T) {
	calls := 0
	repo := &unclaimRepo{}
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	s := &Service{repo: repo, jobs: downSigner{calls: &calls}, logger: logger.NewNop(), now: func() time.Time { return now }}
	tenant := shared.NewID()
	a, b := breakerCmd(t, tenant), breakerCmd(t, tenant)

	if s.signerHeld() != nil {
		t.Fatal("a fresh breaker holds claims")
	}
	if out := s.signClaimed(context.Background(), tenant, shared.NewID().String(), []*commanddom.Command{a, b}, nil); len(out) != 0 {
		t.Fatalf("handed out %d unsigned jobs", len(out))
	}
	if calls != 1 {
		t.Fatalf("signer asked %d times, want once per claim", calls)
	}
	if len(repo.counted) != 0 || len(repo.platform) != 2 {
		t.Fatalf("take-backs counted %d, platform %d: a signer outage must not count against the jobs", len(repo.counted), len(repo.platform))
	}

	var held *SignerUnavailableError
	if err := s.signerHeld(); !errors.As(err, &held) || held.RetryAfter != signerBreakerMin || !errors.Is(err, ErrSignerUnavailable) {
		t.Fatalf("after one failure: %v, want held for %s", err, signerBreakerMin)
	}
	now = now.Add(signerBreakerMin)
	if s.signerHeld() != nil {
		t.Fatal("still held after the backoff")
	}
	// Still down: the backoff doubles, up to the maximum.
	for range 6 {
		s.signClaimed(context.Background(), tenant, shared.NewID().String(), []*commanddom.Command{a}, nil)
	}
	if err := s.signerHeld(); !errors.As(err, &held) || held.RetryAfter != signerBreakerMax {
		t.Fatalf("after repeated failures: %v, want held for %s", err, signerBreakerMax)
	}
	// A signed job closes it.
	s.jobs = capturingSigner{got: &jobsign.Statement{}}
	if out := s.signClaimed(context.Background(), tenant, shared.NewID().String(), []*commanddom.Command{b}, nil); len(out) != 1 {
		t.Fatalf("handed out %d, want 1", len(out))
	}
	if s.signerHeld() != nil {
		t.Fatal("held after the signer came back")
	}
	// Without signing there is nothing to hold.
	s.jobs = nil
	s.signer.failed(now)
	if s.signerHeld() != nil {
		t.Fatal("an unsigned platform held claims")
	}
}

// boundRepo is unclaimRepo that can also read a command and fail a pending
// one, as the repository does.
type boundRepo struct {
	unclaimRepo
	cmds   map[shared.ID]*commanddom.Command
	failed []shared.ID
	msgs   []string
}

func (r *boundRepo) GetByTenantAndID(_ context.Context, tenant, id shared.ID) (*commanddom.Command, error) {
	if c, ok := r.cmds[id]; ok && c.TenantID == tenant {
		return c, nil
	}
	return nil, shared.ErrNotFound
}

func (r *boundRepo) NarrowPendingPayload(context.Context, *commanddom.Command, json.RawMessage, commanddom.ChangeNote) (bool, error) {
	return false, nil
}

func (r *boundRepo) FailPending(_ context.Context, c *commanddom.Command, msg string) (bool, error) {
	r.failed = append(r.failed, c.ID)
	r.msgs = append(r.msgs, msg)
	return true, nil
}

// A job whose read-back or stamping always fails was taken back for free on
// every poll, for ever. After 5 free take-backs in a row without a
// successful hand-out it is failed with a reason; other jobs go on, a signer
// outage never counts, a hand-out starts the count again, and another
// organization's job is counted apart.
func TestSignerBreaker_FreeTakeBackIsBounded(t *testing.T) {
	ctx := context.Background()
	tenant, other := shared.NewID(), shared.NewID()
	stuck, fine, down, reset := breakerCmd(t, tenant), breakerCmd(t, tenant), breakerCmd(t, tenant), breakerCmd(t, tenant)
	foreign := breakerCmd(t, other)
	foreign.ID = stuck.ID // the same id under another organization is another job
	repo := &boundRepo{cmds: map[shared.ID]*commanddom.Command{
		stuck.ID: stuck, fine.ID: fine, down.ID: down, reset.ID: reset,
	}}
	calls := 0
	s := &Service{repo: repo, jobs: downSigner{calls: &calls}, logger: logger.NewNop(), now: time.Now}
	sensor := shared.NewID().String()

	for i := range 4 {
		s.unclaimPlatform(ctx, tenant, stuck.ID, sensor, false)
		if len(repo.failed) != 0 {
			t.Fatalf("failed after %d free take-backs, want 5", i+1)
		}
	}
	// Another job and another organization do not share the count.
	s.unclaimPlatform(ctx, tenant, fine.ID, sensor, false)
	s.unclaimPlatform(ctx, other, foreign.ID, sensor, false)
	if len(repo.failed) != 0 {
		t.Fatalf("a different job or organization was failed: %v", repo.failed)
	}
	s.unclaimPlatform(ctx, tenant, stuck.ID, sensor, false)
	if len(repo.failed) != 1 || repo.failed[0] != stuck.ID || repo.msgs[0] == "" {
		t.Fatalf("after the 5th free take-back: failed %v %q, want the stuck job with a reason", repo.failed, repo.msgs)
	}

	// A signer that does not answer never counts, however long it lasts.
	for range 20 {
		s.signClaimed(ctx, tenant, sensor, []*commanddom.Command{down}, nil)
	}
	if len(repo.failed) != 1 {
		t.Fatalf("a signer outage failed a job: %v", repo.failed)
	}

	// A successful hand-out starts the count again.
	for range 4 {
		s.unclaimPlatform(ctx, tenant, reset.ID, sensor, false)
	}
	s.jobs = capturingSigner{got: &jobsign.Statement{}}
	if out := s.signClaimed(ctx, tenant, sensor, []*commanddom.Command{reset}, nil); len(out) != 1 {
		t.Fatalf("handed out %d, want 1", len(out))
	}
	for range 4 {
		s.unclaimPlatform(ctx, tenant, reset.ID, sensor, false)
	}
	if len(repo.failed) != 1 {
		t.Fatalf("a job handed out in between was failed: %v", repo.failed)
	}
}

// A refusal by the signer, or content it cannot pin, fails that job and does
// not hold other claims: only a signer that does not answer does.
func TestSignerBreaker_RefusalDoesNotHold(t *testing.T) {
	ctx := context.Background()
	tenant := shared.NewID()
	a := breakerCmd(t, tenant)
	repo := &boundRepo{cmds: map[shared.ID]*commanddom.Command{a.ID: a}}
	s := &Service{repo: repo, jobs: refusingSigner{}, logger: logger.NewNop(), now: time.Now}
	s.signClaimed(ctx, tenant, shared.NewID().String(), []*commanddom.Command{a}, nil)
	if s.signerHeld() != nil {
		t.Fatal("a refusal held claims")
	}
	if len(repo.failed) != 1 {
		t.Fatalf("a refused job failed %d times, want once", len(repo.failed))
	}
	if len(repo.platform) != 0 {
		t.Fatalf("a refusal was taken back as the platform's fault: %d", len(repo.platform))
	}
}

// refusingSigner answers, and refuses the job for good.
type refusingSigner struct{}

func (refusingSigner) SignJob(context.Context, jobsign.Statement) (json.RawMessage, error) {
	return nil, fmt.Errorf("%w: %w", ErrJobRefused, &jobsign.RefusalError{Status: 403, Reason: "scope", Detail: "outside the ledger"})
}

// A failure that is not about one job (the organization's policy cannot be
// read, the database blips) must never fail jobs: only a cause tied to the
// job itself counts towards the bound.
func TestSignerBreaker_PlatformWideErrorNeverCountsTowardsTheBound(t *testing.T) {
	ctx := context.Background()
	tenant := shared.NewID()
	a, b := breakerCmd(t, tenant), breakerCmd(t, tenant)
	repo := &boundRepo{cmds: map[shared.ID]*commanddom.Command{a.ID: a, b.ID: b}}
	s := &Service{repo: repo, logger: logger.NewNop(), now: time.Now}
	sensor := shared.NewID().String()

	for range 10 {
		s.takeBackForError(ctx, errors.New("tenant policy: connection reset"), tenant, a.ID, sensor, false)
	}
	if len(repo.failed) != 0 {
		t.Fatalf("a platform-wide error failed %d jobs: %v", len(repo.failed), repo.failed)
	}
	if len(repo.platform) != 10 || len(repo.counted) != 0 {
		t.Fatalf("take-backs: free %d, counted %d, want 10 free", len(repo.platform), len(repo.counted))
	}
	// A cause tied to the job still ends in a failure after 5.
	for range 5 {
		s.takeBackForError(ctx, jobFault(errors.New("command payload: bad json")), tenant, b.ID, sensor, false)
	}
	if len(repo.failed) != 1 || repo.failed[0] != b.ID {
		t.Fatalf("a job-specific error failed %v, want only job b", repo.failed)
	}
}

// A job whose read-back or stamping keeps failing on its own, while other
// jobs are handed out, is not taken back for free for ever: it fails after 5
// with its reason. A hand-out of the job itself starts its count again.
func TestSignerBreaker_OneJobThatKeepsFailingFailsWhileOthersAreHandedOut(t *testing.T) {
	ctx := context.Background()
	tenant := shared.NewID()
	stuck, other, again := breakerCmd(t, tenant), breakerCmd(t, tenant), breakerCmd(t, tenant)
	repo := &boundRepo{cmds: map[shared.ID]*commanddom.Command{stuck.ID: stuck, other.ID: other, again.ID: again}}
	s := &Service{repo: repo, jobs: capturingSigner{got: &jobsign.Statement{}}, logger: logger.NewNop(), now: time.Now}
	sensor := shared.NewID().String()
	readBack := errors.New("read back: connection reset")
	handOut := func(c *commanddom.Command) {
		t.Helper()
		if out := s.signClaimed(ctx, tenant, sensor, []*commanddom.Command{c}, nil); len(out) != 1 {
			t.Fatalf("handed out %d, want 1", len(out))
		}
	}

	for i := range 4 {
		s.takeBackForError(ctx, readBack, tenant, stuck.ID, sensor, false)
		handOut(other)
		if len(repo.failed) != 0 {
			t.Fatalf("failed after %d take-backs", i+1)
		}
	}
	s.takeBackForError(ctx, readBack, tenant, stuck.ID, sensor, false)
	if len(repo.failed) != 1 || repo.failed[0] != stuck.ID || repo.msgs[0] == "" {
		t.Fatalf("after the 5th take-back with other jobs handed out: failed %v %q, want the stuck job with a reason", repo.failed, repo.msgs)
	}

	// The job's own hand-out starts its count again.
	for range 4 {
		s.takeBackForError(ctx, readBack, tenant, again.ID, sensor, false)
		handOut(other)
	}
	handOut(again)
	for range 4 {
		s.takeBackForError(ctx, readBack, tenant, again.ID, sensor, false)
		handOut(other)
	}
	if len(repo.failed) != 1 {
		t.Fatalf("a job handed out in between was failed: %v", repo.failed)
	}
}

// An outage that is over must not fail a job after one or two more failures:
// the failures during the outage (nothing handed out) do not count towards
// the bound. After the platform hands out jobs again the job needs its own
// failures to reach it.
func TestSignerBreaker_OutageThenRecoveryDoesNotFailAJobEarly(t *testing.T) {
	ctx := context.Background()
	tenant := shared.NewID()
	a, other := breakerCmd(t, tenant), breakerCmd(t, tenant)
	repo := &boundRepo{cmds: map[shared.ID]*commanddom.Command{a.ID: a, other.ID: other}}
	s := &Service{repo: repo, jobs: capturingSigner{got: &jobsign.Statement{}}, logger: logger.NewNop(), now: time.Now}
	sensor := shared.NewID().String()
	dbDown := errors.New("read back: connection refused")

	for range 4 { // outage: nothing is handed out
		s.takeBackForError(ctx, dbDown, tenant, a.ID, sensor, false)
	}
	if out := s.signClaimed(ctx, tenant, sensor, []*commanddom.Command{other}, nil); len(out) != 1 { // recovery
		t.Fatalf("handed out %d, want 1", len(out))
	}
	s.takeBackForError(ctx, dbDown, tenant, a.ID, sensor, false)
	if len(repo.failed) != 0 {
		t.Fatalf("failed after one failure since the outage ended: %v", repo.failed)
	}
	for range 5 { // five failures since the recovery, others going out
		s.takeBackForError(ctx, dbDown, tenant, a.ID, sensor, false)
		s.signClaimed(ctx, tenant, sensor, []*commanddom.Command{other}, nil)
	}
	if len(repo.failed) != 1 || repo.failed[0] != a.ID || repo.msgs[0] == "" {
		t.Fatalf("after 5 failures since the recovery: failed %v %q, want the job with a reason", repo.failed, repo.msgs)
	}
}

// Fakes for the causes that stop one job before the signer is asked.
type limitsFails struct{}

func (limitsFails) StatementLimits(_ context.Context, _ shared.ID, targets []string, _ scopedom.Tier) ([]jobsign.Limit, error) {
	if len(targets) == 1 && targets[0] == badTarget {
		return nil, errors.New("limits: targets cannot be resolved")
	}
	return nil, nil
}

const badTarget = "bad.example.com"

const badPayload = `{"scanner":"nuclei","targets":["bad.example.com"]}`

type zoneFails struct{}

func (zoneFails) StatementZoneFor(context.Context, shared.ID, shared.ID) (*jobsign.StatementZone, error) {
	return nil, errors.New("zone: cannot be read")
}

type pinFails struct{}

func (pinFails) PinJobContent(_ context.Context, req PinRequest) ([]protov2.JobContent, []protov2.JobInput, error) {
	if strings.Contains(string(req.Payload), badTarget) {
		return nil, nil, errors.New("pack store: timeout")
	}
	return nil, nil, nil
}

type limitSensor struct{}

func (limitSensor) GetByTenantAndID(context.Context, shared.ID, shared.ID) (*sensordom.Sensor, error) {
	return &sensordom.Sensor{Reported: sensordom.CapabilityReport{Capabilities: []string{jobsign.CapabilityScopeLimits}}}, nil
}

// answeringSigner signs every job and counts the calls.
type answeringSigner struct{ calls *int }

func (a answeringSigner) SignJob(context.Context, jobsign.Statement) (json.RawMessage, error) {
	*a.calls++
	return json.RawMessage(`{}`), nil
}

// A job that cannot be prepared (its web scope, its custom templates, its
// targets' limits, its zone, its pinned content) does not stop the others:
// the signer is not down, the breaker stays closed, the rest of the claim is
// signed, and the next poll of any organization is served. Only a signer that
// does not answer holds claims.
func TestSignerBreaker_AJobThatCannotBePreparedDoesNotStopTheOthers(t *testing.T) {
	ctx := context.Background()
	type cause struct {
		name   string
		make   func(c *commanddom.Command)
		setup  func(s *Service)
		jobErr bool // fails after 5 tries; else at once
	}
	causes := []cause{
		{name: "web scope", jobErr: true, make: func(c *commanddom.Command) {
			c.Payload = json.RawMessage(`{"scanner":"nuclei","targets":["a.example.com"],"web_scope":"x","deny_paths_wildcard":1}`)
		}},
		{name: "template digests", make: func(c *commanddom.Command) {
			c.Payload = json.RawMessage(`{"scanner":"nuclei","targets":["a.example.com"],"custom_templates":[{"content":"!!not base64!!"}]}`)
		}},
		{name: "statement limits", jobErr: true, make: func(c *commanddom.Command) { c.Payload = json.RawMessage(badPayload) }, setup: func(s *Service) {
			s.sensors, s.limits = limitSensor{}, limitsFails{}
		}},
		{name: "instance zone", jobErr: true, make: func(c *commanddom.Command) {
			if err := c.SetPlatformJob(50); err != nil {
				t.Fatal(err)
			}
		}, setup: func(s *Service) { s.instanceZones = zoneFails{} }},
		{name: "pinned content", jobErr: true, make: func(c *commanddom.Command) { c.Payload = json.RawMessage(badPayload) }, setup: func(s *Service) { s.content = pinFails{} }},
	}
	for _, tc := range causes {
		t.Run(tc.name, func(t *testing.T) {
			orgA, orgB := shared.NewID(), shared.NewID()
			bad, goodA, goodB := breakerCmd(t, orgA), breakerCmd(t, orgA), breakerCmd(t, orgB)
			if tc.make != nil {
				tc.make(bad)
			}
			repo := &boundRepo{cmds: map[shared.ID]*commanddom.Command{bad.ID: bad, goodA.ID: goodA, goodB.ID: goodB}}
			calls := 0
			now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
			s := &Service{repo: repo, jobs: answeringSigner{calls: &calls}, logger: logger.NewNop(), now: func() time.Time { return now }}
			if tc.setup != nil {
				tc.setup(s)
			}
			sensor := shared.NewID().String()

			// The same claim: the job that cannot be prepared is left out, the good one is signed.
			var out []*commanddom.Command
			for i := 1; i <= 5; i++ {
				out = s.signClaimed(ctx, orgA, sensor, []*commanddom.Command{bad, goodA}, nil)
				if len(out) != 1 || out[0].ID != goodA.ID {
					t.Fatalf("claim %d: handed out %d jobs, want only the good one", i, len(out))
				}
				if err := s.signerHeld(); err != nil {
					t.Fatalf("claim %d: a job that cannot be prepared opened the breaker: %v", i, err)
				}
				// Another organization's poll in between is served.
				if out := s.signClaimed(ctx, orgB, sensor, []*commanddom.Command{goodB}, nil); len(out) != 1 {
					t.Fatalf("claim %d: another organization got %d jobs, want 1", i, len(out))
				}
				if tc.jobErr && i < 5 && len(repo.failed) != 0 {
					t.Fatalf("claim %d: the job that cannot be prepared failed before the 5th take-back: %v", i, repo.msgs)
				}
			}
			if !tc.jobErr {
				if len(repo.failed) == 0 || repo.failed[0] != bad.ID {
					t.Fatalf("a job with unusable content was not failed: %v", repo.failed)
				}
				return
			}
			if len(repo.failed) != 1 || repo.failed[0] != bad.ID || repo.msgs[0] == "" {
				t.Fatalf("after 5 claims: failed %v %q, want that job once, with a reason", repo.failed, repo.msgs)
			}
		})
	}
}

// A signer that answers a statement with a refusal is up; a refusal (400, 413,
// 429) never holds claims either.
func TestSignerBreaker_RefusalsNeverHold(t *testing.T) {
	for _, status := range []int{400, 413, 429} {
		tenant := shared.NewID()
		a := breakerCmd(t, tenant)
		repo := &boundRepo{cmds: map[shared.ID]*commanddom.Command{a.ID: a}}
		s := &Service{repo: repo, jobs: statusSigner{status: status}, logger: logger.NewNop(), now: time.Now}
		s.signClaimed(context.Background(), tenant, shared.NewID().String(), []*commanddom.Command{a}, nil)
		if err := s.signerHeld(); err != nil {
			t.Fatalf("status %d held claims: %v", status, err)
		}
	}
}

type statusSigner struct{ status int }

func (r statusSigner) SignJob(context.Context, jobsign.Statement) (json.RawMessage, error) {
	return nil, fmt.Errorf("%w: %w", ErrJobRefused, &jobsign.RefusalError{Status: r.status, Reason: "other"})
}

// Only the signer not answering is an outage. An error the signer call
// returns that says nothing about the signer (any other error, now or in a
// future version) does not hold claims.
func TestSignerBreaker_OnlyATypedOutageOpensIt(t *testing.T) {
	tenant := shared.NewID()
	a := breakerCmd(t, tenant)
	repo := &boundRepo{cmds: map[shared.ID]*commanddom.Command{a.ID: a}}
	s := &Service{repo: repo, jobs: errSigner{err: errors.New("statement does not encode")}, logger: logger.NewNop(), now: time.Now}
	for range 3 {
		s.signClaimed(context.Background(), tenant, shared.NewID().String(), []*commanddom.Command{a}, nil)
	}
	if err := s.signerHeld(); err != nil {
		t.Fatalf("an untyped error held claims: %v", err)
	}
	if len(repo.failed) != 0 {
		t.Fatalf("an untyped error failed the job after 3 tries: %v", repo.failed)
	}
	// The typed outage does.
	s.jobs = errSigner{err: fmt.Errorf("job signer: %w", ErrSignerDown)}
	s.signClaimed(context.Background(), tenant, shared.NewID().String(), []*commanddom.Command{a}, nil)
	if s.signerHeld() == nil {
		t.Fatal("a signer outage did not hold claims")
	}
}

type errSigner struct{ err error }

func (e errSigner) SignJob(context.Context, jobsign.Statement) (json.RawMessage, error) {
	return nil, e.err
}

// When the hold ends, one claim asks the signer; the others keep waiting
// until that probe has an answer. Without it every sensor polling at the
// same instant would reach a signer that may still be down.
func TestSignerBreaker_OneClaimProbesAfterTheHold(t *testing.T) {
	calls := 0
	repo := &unclaimRepo{}
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	s := &Service{repo: repo, jobs: downSigner{calls: &calls}, logger: logger.NewNop(), now: func() time.Time { return now }}
	tenant := shared.NewID()
	a := breakerCmd(t, tenant)
	sensor := shared.NewID().String()
	s.signClaimed(context.Background(), tenant, sensor, []*commanddom.Command{a}, nil)
	if s.signerHeld() == nil {
		t.Fatal("not held after the outage")
	}
	now = now.Add(signerBreakerMin)

	admitted := 0
	for range 50 {
		if s.signerHeld() == nil {
			admitted++
		}
	}
	if admitted != 1 {
		t.Fatalf("%d claims reached the signer after the hold, want 1 (the probe)", admitted)
	}
	// The probe is answered (still down): held again for longer.
	s.signClaimed(context.Background(), tenant, sensor, []*commanddom.Command{a}, nil)
	if s.signerHeld() == nil {
		t.Fatal("not held after the probe failed")
	}
	now = now.Add(signerBreakerMax)
	if s.signerHeld() != nil {
		t.Fatal("no new probe after the second hold")
	}
	// The probe is answered (up): everyone is admitted.
	s.jobs = answeringSigner{calls: &calls}
	s.signClaimed(context.Background(), tenant, sensor, []*commanddom.Command{a}, nil)
	for range 5 {
		if err := s.signerHeld(); err != nil {
			t.Fatalf("held after the probe succeeded: %v", err)
		}
	}
	// A probe whose claim never reaches the signer does not wedge claims.
	s.signer.failed(now)
	now = now.Add(signerBreakerMax)
	if s.signerHeld() != nil {
		t.Fatal("no probe after the hold")
	}
	now = now.Add(time.Minute)
	if s.signerHeld() != nil {
		t.Fatal("an unanswered probe held claims for good")
	}
}

// signHook signs, running hook first (while the call is in flight).
type signHook struct{ hook func() }

func (h signHook) SignJob(context.Context, jobsign.Statement) (json.RawMessage, error) {
	h.hook()
	return json.RawMessage(`{}`), nil
}

// A signing call that began before the signer failed and ends after must not
// close the breaker the failure opened: it says nothing about the signer now.
func TestSignerBreaker_ASuccessThatBeganBeforeTheOutageDoesNotCloseIt(t *testing.T) {
	repo := &unclaimRepo{}
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	s := &Service{repo: repo, logger: logger.NewNop(), now: func() time.Time { return now }}
	s.jobs = signHook{hook: func() {
		now = now.Add(time.Second)
		s.signer.failed(now) // another claim found the signer down meanwhile
		now = now.Add(time.Second)
	}}
	tenant := shared.NewID()
	a := breakerCmd(t, tenant)
	if out := s.signClaimed(context.Background(), tenant, shared.NewID().String(), []*commanddom.Command{a}, nil); len(out) != 1 {
		t.Fatalf("handed out %d, want 1", len(out))
	}
	if s.signerHeld() == nil {
		t.Fatal("a success that began before the outage closed the breaker")
	}
}

// claimRepo is a repository of one pending command that a sensor can claim.
type claimRepo struct {
	unclaimRepo
	cmd     *commanddom.Command
	claimed bool
}

func (r *claimRepo) GetByTenantAndID(context.Context, shared.ID, shared.ID) (*commanddom.Command, error) {
	cp := *r.cmd
	if r.claimed {
		cp.Status = commanddom.CommandStatusAcknowledged
	}
	return &cp, nil
}

func (r *claimRepo) ClaimForSensor(context.Context, shared.ID, shared.ID, string) (bool, error) {
	r.claimed = true
	return true, nil
}

// The claim by id follows the same rule as a poll: an error of the signer
// call that is not the signer not answering hands the job back and holds
// nobody's claims; only the typed outage does.
func TestSignerBreaker_TransitionHoldsClaimsOnlyForATypedOutage(t *testing.T) {
	ctx := context.Background()
	tenant, sensor := shared.NewID(), shared.NewID()
	cmd := breakerCmd(t, tenant)
	repo := &claimRepo{cmd: cmd}
	s := &Service{repo: repo, logger: logger.NewNop(), now: time.Now,
		jobs: errSigner{err: errors.New("statement does not encode")}}
	in := TransitionInput{TenantID: tenant.String(), SensorID: sensor.String(), CommandID: cmd.ID.String()}

	if _, err := s.Transition(ctx, TransitionClaim, in); err == nil {
		t.Fatal("an unsigned job was handed out")
	}
	if len(repo.counted)+len(repo.platform) == 0 {
		t.Fatal("the job was not taken back")
	}
	if err := s.signerHeld(); err != nil {
		t.Fatalf("an untyped error in the claim by id held claims for everyone: %v", err)
	}

	repo.claimed = false
	s.jobs = errSigner{err: fmt.Errorf("job signer: %w", ErrSignerDown)}
	if _, err := s.Transition(ctx, TransitionClaim, in); err == nil {
		t.Fatal("an unsigned job was handed out")
	}
	if s.signerHeld() == nil {
		t.Fatal("a signer outage in the claim by id did not hold claims")
	}
}

// failingCountRepo is a batch-claiming repository whose first read fails, so
// a claim ends before it signs anything.
type failingCountRepo struct {
	unclaimRepo
}

func (failingCountRepo) ClaimManyForSensor(context.Context, shared.ID, shared.ID, []string, []shared.ID) ([]shared.ID, error) {
	return nil, nil
}

func (failingCountRepo) CountHeldScans(context.Context, shared.ID, shared.ID) (int, error) {
	return 0, errors.New("count held scans: connection reset")
}

// The claim admitted as the probe may end without asking the signer (it found
// no job, or a read failed). It must not leave the others waiting for the
// probe's whole timeout: the next claim probes at once.
func TestSignerBreaker_AProbeThatNeverReachesTheSignerFreesTheNextClaim(t *testing.T) {
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	s := &Service{repo: failingCountRepo{}, jobs: answeringSigner{calls: new(int)}, logger: logger.NewNop(),
		now: func() time.Time { return now }}
	s.signer.failed(now)
	now = now.Add(signerBreakerMin)

	tenant, sensor := shared.NewID(), shared.NewID()
	if _, err := s.Claim(context.Background(), ClaimInput{TenantID: tenant.String(), SensorID: sensor.String()}); err == nil ||
		errors.Is(err, ErrSignerUnavailable) {
		t.Fatalf("the probe claim: %v, want the read failure (it was admitted)", err)
	}
	if err := s.signerHeld(); err != nil {
		t.Fatalf("a probe that never reached the signer still holds the next claim: %v", err)
	}
}
