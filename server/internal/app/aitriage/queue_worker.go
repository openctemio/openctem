package aitriage

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/internal/safego"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	// queueLook is how often a replica looks for work nobody told it about.
	queueLook = 2 * time.Second
	// queueUpkeep is how often it looks for runs of dead workers and from before
	// the queue.
	queueUpkeep = 30 * time.Second
	// queueWorkers bounds the runs of one replica at the same time, over all
	// connections. What protects a model is its number of places.
	queueWorkers = 20
	// budgetRetry is when a run looks again whether there is budget.
	budgetRetry = 30 * time.Minute
	// failedRetry is how long a failed run waits, times the tries so far.
	failedRetry = 30 * time.Second
	// noAIAccessRetry is when a run is looked at again whose people cannot use AI.
	// Giving one of them AI wakes it at once (Queue.WakeHeld).
	noAIAccessRetry = time.Hour
	// behindOthersMax bounds how long a run lets others go first: that much later
	// than the others it is answered when a provider that was away is back.
	behindOthersMax = 2 * time.Minute
	// connectionChangedRetry is when a run is prepared again after the platform's
	// model changed right before the call.
	connectionChangedRetry = time.Second
	// fillAtOnce bounds the marked findings queued in one round.
	fillAtOnce = 200
)

// errNoEnd: the run took longer than MaxClaimTime.
var errNoEnd = errors.New("the run did not end")

// QueueWorker runs what waits in the queue (docs/specs/ai-work-queue.md): a
// place at the model first, then the run whose turn it is, then once more
// everything that may have changed while it waited.
type QueueWorker struct {
	svc   *AITriageService
	queue aitriagedom.Queue
	log   *logger.Logger

	// last is the connection a run was started on last; only drain uses it. It
	// is a name, so the turn goes on when that connection has no work any more.
	last string

	slots chan struct{}
	wake  chan struct{}
	stop  context.CancelFunc
	wg    sync.WaitGroup
}

// NewQueueWorker returns the worker of one replica.
func NewQueueWorker(svc *AITriageService, q aitriagedom.Queue, log *logger.Logger) *QueueWorker {
	return &QueueWorker{svc: svc, queue: q, log: log.With("component", "ai-queue"),
		slots: make(chan struct{}, queueWorkers), wake: make(chan struct{}, 1)}
}

// ProcessTriage takes a task of the job queue that the version before wrote. The
// row decides: one that still waits is put into the queue, any other was dealt
// with.
func (w *QueueWorker) ProcessTriage(ctx context.Context, resultID, tenantID, findingID shared.ID) error {
	if err := w.takeUp(ctx, aitriagedom.ClaimedRun{Run: resultID, Tenant: tenantID, Finding: findingID}); err != nil {
		return err
	}
	w.Wake()
	return nil
}

// GiveUp ends such a task only: the row still waits, and the worker finds it
// there (takeUpOld).
func (w *QueueWorker) GiveUp(context.Context, shared.ID, shared.ID) error { return nil }

// Wake makes the worker look now.
func (w *QueueWorker) Wake() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Start starts the worker.
func (w *QueueWorker) Start(ctx context.Context) {
	ctx, w.stop = context.WithCancel(ctx)
	w.wg.Add(1)
	safego.Go(w.log, "ai-queue", func() {
		defer w.wg.Done()
		look, upkeep := time.NewTicker(queueLook), time.NewTicker(queueUpkeep)
		defer look.Stop()
		defer upkeep.Stop()
		w.keepUp(ctx)
		for {
			w.drain(ctx)
			select {
			case <-ctx.Done():
				return
			case <-look.C:
			case <-w.wake:
			case <-upkeep.C:
				w.keepUp(ctx)
			}
		}
	})
}

// Stop ends the worker. Runs that have begun are given up; another replica, or
// this one after its start, takes them up again.
func (w *QueueWorker) Stop() {
	if w.stop != nil {
		w.stop()
	}
	w.wg.Wait()
}

// keepUp takes up what a dead worker left and what waited before the queue.
func (w *QueueWorker) keepUp(ctx context.Context) {
	ended, back, err := w.queue.ReturnDead(ctx)
	if err != nil {
		w.log.Error("runs of dead workers not taken up", "error", err)
	}
	for _, c := range back {
		w.svc.announceChanged(c.Tenant, c.Finding)
	}
	for _, c := range ended {
		metrics.AITriageRunsTotal.WithLabelValues(FailStuck).Inc()
		w.svc.announceFailure(ctx, c.Tenant, c.Run)
	}
	old, err := w.queue.Unassigned(ctx, 500)
	if err != nil {
		w.log.Error("runs from before the queue not read", "error", err)
		return
	}
	for _, c := range old {
		if err := w.takeUp(ctx, c); err != nil {
			w.log.Error("a run from before the queue was not taken up", "error", err, "result_id", c.Run.String())
		}
	}
	w.svc.fillFromMarks(ctx, fillAtOnce)
}

// takeUp puts a waiting run from before the queue into it.
func (w *QueueWorker) takeUp(ctx context.Context, c aitriagedom.ClaimedRun) error {
	connection, _, err := w.svc.connectionOf(ctx, c.Tenant)
	if err != nil {
		return err
	}
	return w.queue.Assign(ctx, c.Tenant, c.Run, connection)
}

// drain starts runs while there are places and work. Connections take turns: one
// run each in a round, from the one after the connection served last. One that
// cannot start a run is out until the next look, so a round without a start is
// the last one. Without a free worker nobody is asked and the rounds end: a
// worker that gets free a moment later must not go to a connection further on,
// the next look begins with the one whose turn it is.
func (w *QueueWorker) drain(ctx context.Context) {
	connections, err := w.queue.Connections(ctx)
	if err != nil {
		w.log.Error("queue not read", "error", err)
		return
	}
	slices.SortFunc(connections, func(a, b aitriagedom.QueuedConnection) int { return cmp.Compare(a.Connection, b.Connection) })
	if i := slices.IndexFunc(connections, func(c aitriagedom.QueuedConnection) bool { return c.Connection > w.last }); i > 0 {
		connections = slices.Concat(connections[i:], connections[:i])
	}
	for len(connections) > 0 {
		again := connections[:0]
		for _, c := range connections {
			if ctx.Err() != nil {
				return
			}
			select {
			case w.slots <- struct{}{}:
			default:
				return
			}
			if w.startOne(ctx, c) {
				w.last = c.Connection
				again = append(again, c)
			}
		}
		connections = again
	}
}

// startOne starts the next run of a connection on the worker taken for it;
// false, with the worker free again, when there is no place or no work.
func (w *QueueWorker) startOne(ctx context.Context, c aitriagedom.QueuedConnection) bool {
	release := func() { <-w.slots }
	placed, leave := ctx, func() {}
	if tenant, ok := w.onConnection(ctx, c); ok {
		var err error
		if placed, leave, err = w.svc.takePlace(aitriagedom.WithRetriesLeft(ctx, true), tenant); err != nil {
			release()
			return false
		}
	}
	runs, err := w.queue.Claim(ctx, c.Connection, 1)
	if err != nil || len(runs) == 0 {
		if err != nil {
			w.log.Error("no run taken from the queue", "error", err)
		}
		leave()
		release()
		return false
	}
	w.wg.Add(1)
	safego.Go(w.log, "ai-queue:run", func() {
		defer w.wg.Done()
		defer w.Wake()
		defer release()
		defer leave()
		w.run(placed, runs[0])
	})
	return true
}

// onConnection finds an organization whose settings still lead to the
// connection: they give the place there. The settings of one that has moved to
// another connection must not hold up the others. Without any, the claimed run
// takes its place itself.
func (w *QueueWorker) onConnection(ctx context.Context, c aitriagedom.QueuedConnection) (shared.ID, bool) {
	for _, t := range c.Tenants {
		if name, _, err := w.svc.connectionOf(ctx, t); err == nil && name == c.Connection {
			return t, true
		}
	}
	return shared.ID{}, false
}

// run does one claimed run, and puts it back when it has to wait.
func (w *QueueWorker) run(ctx context.Context, c aitriagedom.ClaimedRun) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ctx, stop := context.WithTimeoutCause(ctx, aitriagedom.MaxClaimTime, errNoEnd)
	defer stop()
	claimed := ctx // its own variable: ctx gets other values below
	safego.Go(w.log, "ai-queue:renew", func() { w.renew(claimed, cancel, c) })

	// Written also when the replica stops: a run that waits goes back at once.
	put := func(after time.Duration, reason string, failed bool) {
		pctx, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer done()
		if err := w.queue.PutBack(pctx, c, after, reason, failed); err != nil {
			w.log.Error("a run was not put back; it goes back when its claim ends", "error", err, "result_id", c.Run.String())
			return
		}
		w.svc.announceChanged(c.Tenant, c.Finding)
	}
	ctx = aitriagedom.WithClaim(ctx, c)
	switch ok, err := w.stillAsked(ctx, c); {
	case err != nil:
		w.log.Error("rights of the people who asked not read", "error", err, "result_id", c.Run.String())
		put(failedRetry, "", false)
		return
	case ok == nobodyAsks:
		w.svc.endRun(ctx, c, FailRequesterGone)
		return
	case ok == nobodyUsesAI:
		put(noAIAccessRetry, aitriagedom.WaitNoAIAccess, false)
		return
	}
	ctx = aitriagedom.WithRetried(aitriagedom.WithRetriesLeft(ctx, c.Failed+1 < aitriagedom.MaxClaims), c.Failed)
	err := w.svc.ProcessTriage(ctx, c.Run, c.Tenant, c.Finding)
	var wait *aitriagedom.WaitsError
	switch {
	case err != nil && errors.Is(context.Cause(ctx), errNoEnd):
		// It counts as a failure, or a run that hangs would come back for ever.
		if c.Failed < maxTimeoutRetries {
			put(failedRetry*time.Duration(c.Failed+1), "", true)
			return
		}
		ectx, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer done()
		w.svc.endRun(ectx, c, FailTimeout)
	case errors.As(err, &wait):
		put(wait.After, wait.Reason, false)
	case ctx.Err() != nil:
		// Given up (the replica stops, or the claim is somebody else's).
		put(0, "", false)
	case err == nil, errors.Is(err, aitriagedom.ErrTriageFailed):
	default:
		put(failedRetry*time.Duration(c.Failed+1), "", true)
	}
}

// ofCheck reports whether the work is a question of an AI check of many findings.
func ofCheck(ctx context.Context) bool {
	c, ok := aitriagedom.ClaimOf(ctx)
	return ok && c.Check
}

// renew shows that the run lives, and gives it up when somebody else has it.
func (w *QueueWorker) renew(ctx context.Context, giveUp context.CancelFunc, c aitriagedom.ClaimedRun) {
	t := time.NewTicker(aitriagedom.ClaimLease / 4)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if held, err := w.queue.Renew(ctx, c); err == nil && !held {
				giveUp()
				return
			}
		}
	}
}

// stillAsked takes everybody off the run who may not have its result any more,
// and reports whether somebody is left, and whether one of them can use AI. The
// run of people who cannot is kept and waits: they may get AI again. SECURITY:
// right before the call, with the rights of this moment; an error stops the run,
// it does not let it through.
func (w *QueueWorker) stillAsked(ctx context.Context, c aitriagedom.ClaimedRun) (asked, error) {
	people, err := w.queue.People(ctx, c)
	if err != nil {
		return nobodyAsks, err
	}
	if len(people) > 0 && w.svc.requesterRights == nil {
		return nobodyAsks, errRightsUnknown
	}
	keep, uses := make([]shared.ID, 0, len(people)), false
	for _, p := range people {
		may, err := w.svc.requesterRights.MayTriage(ctx, c.Tenant, p, c.Finding)
		if err != nil {
			return nobodyAsks, err
		}
		if !may {
			continue
		}
		keep = append(keep, p)
		if !uses {
			if uses, err = w.svc.requesterRights.UsesAI(ctx, c.Tenant, p); err != nil {
				return nobodyAsks, err
			}
		}
	}
	if len(keep) < len(people) {
		if err := w.queue.Keep(ctx, c, keep); err != nil {
			return nobodyAsks, err
		}
	}
	auto := c.Automatic && !uses
	if auto && !c.Responsible.IsZero() {
		// An automation asked: with the rights its person has now.
		if auto, err = w.svc.responsibleMayTriage(ctx, c.Tenant, c.Responsible, c.Finding); err != nil {
			return nobodyAsks, err
		}
	}
	if auto {
		if uses, err = w.responsibleUsesAI(ctx, c); err != nil {
			return nobodyAsks, err
		}
	}
	switch {
	case uses:
		return goesOn, nil
	case len(keep) > 0 || auto:
		return nobodyUsesAI, nil
	}
	return nobodyAsks, nil
}

// responsibleUsesAI reports whether the person an automatic run counts by can use
// AI. For automatic triage that is whoever turned it on, read now: another
// administrator who saves it takes it over with everything it holds.
func (w *QueueWorker) responsibleUsesAI(ctx context.Context, c aitriagedom.ClaimedRun) (bool, error) {
	if w.svc.requesterRights == nil {
		return false, errRightsUnknown
	}
	person := c.Responsible
	if person.IsZero() {
		settings, err := w.svc.loadAISettings(ctx, c.Tenant)
		if err != nil {
			return false, err
		}
		if person = settings.AutoTriageResponsible(); person.IsZero() {
			return false, nil
		}
	}
	return w.svc.requesterRights.UsesAI(ctx, c.Tenant, person)
}

// asked says what becomes of a run by the people who wait for it.
type asked int

const (
	nobodyAsks asked = iota
	nobodyUsesAI
	goesOn
)

// responsibleMayTriage reports whether the person an automation acts as may ask
// about the finding now.
func (s *AITriageService) responsibleMayTriage(ctx context.Context, tenant, person, finding shared.ID) (bool, error) {
	if s.requesterRights == nil {
		return false, errRightsUnknown
	}
	return s.requesterRights.MayTriage(ctx, tenant, person, finding)
}

var errRightsUnknown = errors.New("nobody can say what the people who asked may see")

// connectionOf names the connection an organization's runs use now.
func (s *AITriageService) connectionOf(ctx context.Context, tenantID shared.ID) (name string, isShared bool, err error) {
	settings, err := s.loadAISettings(ctx, tenantID)
	if err != nil {
		return "", false, err
	}
	name, isShared = llm.ConnectionOf(settings.EffectiveMode(), tenantID.String())
	return name, isShared, nil
}

// claimedContext reads a claimed run with the organization's token limit.
func (s *AITriageService) claimedContext(ctx context.Context, tenantID, resultID shared.ID) (*aitriagedom.TriageContext, error) {
	t, err := s.triageRepo.GetTriageContext(ctx, tenantID, resultID)
	if err != nil {
		return nil, err
	}
	if t.MonthlyTokenLimit > 0 && t.TokensUsedMonth >= t.MonthlyTokenLimit {
		return nil, aitriagedom.ErrTokenLimitExceeded
	}
	return t, nil
}

// endRun ends a claimed run with a code, unless it has ended.
func (s *AITriageService) endRun(ctx context.Context, c aitriagedom.ClaimedRun, code string) {
	t, err := s.triageRepo.GetTriageContext(ctx, c.Tenant, c.Run)
	if err != nil {
		s.logger.Error("AI triage: run not ended", "error", err, "result_id", c.Run.String())
		return
	}
	if t.Result.Status() == aitriagedom.TriageStatusProcessing {
		_ = s.failTriage(ctx, t.Result, code)
	}
}

// announceFailure tells the finding's page about a run the queue ended.
func (s *AITriageService) announceFailure(ctx context.Context, tenantID, resultID shared.ID) {
	r, err := s.triageRepo.GetByID(ctx, tenantID, resultID)
	if err != nil {
		return
	}
	s.tellAskers(ctx, tenantID, r.FindingID(), resultID, true)
	s.announceChanged(tenantID, r.FindingID())
}
