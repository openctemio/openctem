package scan

// The scan scheduler (docs/architecture/scan-lifecycle.md, "Scheduling an
// occurrence"). Every API replica runs one. It claims due occurrences, at
// most as many as it has free workers, and starts them.
//
// A claim is a lease on the occurrence, and next_run_at moves on only once
// the outcome is stored: a run (started, failed or blocked), a recorded skip
// or miss, or a deferral. The start itself is not one transaction with the
// claim: it runs every trigger gate, over many statements and connections,
// and locks the scan row itself when it creates the run. So a replica that
// dies leaves the occurrence due, its lease runs out, and another replica
// takes it. The unique key (scan_id, scheduled_for) keeps that to one run.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/internal/safego"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	defaultScheduleInterval = time.Minute
	// defaultScheduleWorkers is how many scans one replica starts at once.
	defaultScheduleWorkers = 8
	// scheduleStartTimeout ends one start. It is shorter than the lease, so
	// a replica has stopped working on an occurrence before another one may
	// take it.
	scheduleStartTimeout = 5 * time.Minute
	scheduleClaimLease   = 7 * time.Minute
	// scheduleSettleTimeout bounds the writes that store an outcome. They
	// are made even when the start ran out of time.
	scheduleSettleTimeout = 10 * time.Second
	// scheduleWatchGap is how long every replica may be silent before the
	// occurrences that passed meanwhile count as missed.
	scheduleWatchGap = 5 * time.Minute
	// maxStartAttempts is how often a start that fails for an internal
	// reason (or takes its replica down) is tried before the occurrence is
	// recorded as a blocked run.
	maxStartAttempts = 5
	// scheduleDrain is how long Stop lets the starts in progress finish
	// before it cancels them, and then how long it waits for them to end.
	scheduleDrain = 5 * time.Second
)

// CodeScheduledStartFailed is the refusal code of a scheduled run the
// platform could not start after maxStartAttempts.
const CodeScheduledStartFailed = "SCHEDULED_START_FAILED"

var errScheduledStartFailed = shared.NewDomainError(CodeScheduledStartFailed,
	"This scheduled run could not be started because of an internal error, also after several attempts. Run the scan now, or wait for its next scheduled run.",
	shared.ErrInternal)

// ScanScheduler starts the scheduled runs that are due.
type ScanScheduler struct {
	store       scan.ScheduleStore
	scanService *Service
	// start starts one run: Service.TriggerScan, with every gate.
	start  func(context.Context, TriggerScanExecInput) (*scanrun.Run, error)
	logger *logger.Logger

	interval time.Duration
	drain    time.Duration
	holder   string

	// slots holds one token per start in progress; its capacity is the
	// worker bound, across ticks.
	slots chan struct{}

	stopOnce sync.Once
	stopCh   chan struct{}
	loop     sync.WaitGroup
	starts   sync.WaitGroup
	// ctx is the parent of every start; Stop cancels it.
	ctx    context.Context
	cancel context.CancelFunc

	// Used by the loop only.
	ticker *time.Ticker
	now    time.Time // what "due" is measured against, moved by each tick
	turn   shared.ID // the organization served last

	watchMu sync.RWMutex
	// watchedSince: since when a scheduler has been running, on any replica.
	watchedSince time.Time
}

// ScanSchedulerConfig holds configuration for the scan scheduler.
type ScanSchedulerConfig struct {
	// CheckInterval is how often to check for due scans (default: 1 minute)
	CheckInterval time.Duration
	// Workers is how many scans this replica starts at the same time, and
	// the most it claims at once (default: 8).
	Workers int
}

// NewScanScheduler creates a new ScanScheduler.
func NewScanScheduler(
	store scan.ScheduleStore,
	scanService *Service,
	cfg ScanSchedulerConfig,
	log *logger.Logger,
) *ScanScheduler {
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = defaultScheduleInterval
	}
	if cfg.Workers <= 0 {
		cfg.Workers = defaultScheduleWorkers
	}
	host, _ := os.Hostname()
	ctx, cancel := context.WithCancel(context.Background())
	return &ScanScheduler{
		store:        store,
		scanService:  scanService,
		start:        scanService.TriggerScan,
		logger:       log.With("component", "scan_scheduler"),
		interval:     cfg.CheckInterval,
		drain:        scheduleDrain,
		holder:       fmt.Sprintf("%.100s/%s", host, shared.NewID()),
		slots:        make(chan struct{}, cfg.Workers),
		stopCh:       make(chan struct{}),
		ctx:          ctx,
		cancel:       cancel,
		watchedSince: time.Now(),
	}
}

// Start starts the scan scheduler.
func (s *ScanScheduler) Start() {
	s.loop.Add(1)
	safego.Go(s.logger, "scan-scheduler:loop", s.run)
	s.logger.Info("scan scheduler started", "interval", s.interval, "workers", cap(s.slots))
}

// Stop stops claiming, lets the starts in progress finish for a moment and
// then cancels them. An occurrence that did not get its run is given back
// for another replica.
func (s *ScanScheduler) Stop() {
	s.stopOnce.Do(func() { close(s.stopCh) })
	s.loop.Wait()
	done := make(chan struct{})
	safego.Go(s.logger, "scan-scheduler:drain", func() {
		defer close(done)
		s.starts.Wait()
	})
	if !waitFor(done, s.drain) {
		s.logger.Info("canceling the scheduled starts still in progress")
		s.cancel()
		if !waitFor(done, s.drain) {
			// Their claims run out and another replica takes over.
			s.logger.Warn("scheduled starts did not end in time")
		}
	}
	s.cancel()
	s.logger.Info("scan scheduler stopped")
}

func waitFor(done <-chan struct{}, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

func (s *ScanScheduler) stopping() bool {
	select {
	case <-s.stopCh:
		return true
	default:
		return false
	}
}

func (s *ScanScheduler) run() {
	defer s.loop.Done()

	s.ticker = time.NewTicker(s.interval)
	defer s.ticker.Stop()

	// Once at startup, not every tick: this is a configuration defect, not an
	// event. Repeating it every minute would train people to scroll past it,
	// which is how the condition survived unnoticed in the first place.
	_ = safego.Run(s.logger, "scan-scheduler:inert-report", s.reportInertScheduledScans)

	s.tick()
	for {
		_ = safego.Run(s.logger, "scan-scheduler:drain-due", s.drainDue)
		select {
		case <-s.ticker.C:
			s.tick()
		case <-s.stopCh:
			return
		}
	}
}

// tick moves the time "due" is measured against and records that a scheduler
// is running. It also runs while a backlog drains.
func (s *ScanScheduler) tick() {
	s.now = time.Now()
	ctx, cancel := context.WithTimeout(s.ctx, scheduleSettleTimeout)
	defer cancel()
	since, err := s.store.WatchSchedule(ctx, s.holder, scheduleWatchGap)
	if err != nil {
		s.logger.Error("failed to record the schedule watch", "error", logger.SanitizeError(err))
		return
	}
	s.watchMu.Lock()
	s.watchedSince = since
	s.watchMu.Unlock()
}

// drainDue claims and starts due occurrences until none is left. It claims
// only for free workers, so nothing claimed waits here and starts never pile
// up, however slow they are.
func (s *ScanScheduler) drainDue() {
	for {
		free := s.acquire()
		if free == 0 {
			return // stopping
		}
		claims := s.claim(free)
		for i := len(claims); i < free; i++ {
			<-s.slots
		}
		if len(claims) == 0 {
			return
		}
		for _, c := range claims {
			s.starts.Add(1)
			safego.Go(s.logger, "scan-scheduler:start", func() {
				defer func() { <-s.slots; s.starts.Done() }()
				s.startOccurrence(c)
			})
		}
	}
}

// acquire waits for a free worker, takes every one that is free and returns
// how many; 0 when the scheduler stops.
func (s *ScanScheduler) acquire() int {
	for n := 0; n == 0; {
		if s.stopping() {
			return 0
		}
		select {
		case s.slots <- struct{}{}:
			n = 1
		case <-s.ticker.C:
			s.tick()
		case <-s.stopCh:
			return 0
		}
	}
	for n := 1; n < cap(s.slots); n++ {
		select {
		case s.slots <- struct{}{}:
		default:
			return n
		}
	}
	return cap(s.slots)
}

func (s *ScanScheduler) claim(limit int) []scan.ScheduleClaim {
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()
	claims, err := s.store.ClaimDueScans(ctx, scan.ScheduleClaimRequest{
		Now: s.now, After: s.turn, Limit: limit, Lease: scheduleClaimLease,
	})
	if err != nil {
		s.logger.Error("failed to claim due scans", "error", logger.SanitizeError(err))
		return nil
	}
	s.turn = nextTurn(s.turn, claims)
	return claims
}

// nextTurn is the organization served last by claims, going up from turn and
// around: the highest one at or below turn when the round started over, else
// the highest one.
func nextTurn(turn shared.ID, claims []scan.ScheduleClaim) shared.ID {
	var ahead, around string
	from := turn.String()
	for _, c := range claims {
		id := c.TenantID.String()
		if id > from {
			ahead = max(ahead, id)
		} else {
			around = max(around, id)
		}
	}
	last := around
	if last == "" {
		last = ahead
	}
	if id, err := shared.IDFromString(last); err == nil {
		return id
	}
	return turn
}

// startOccurrence settles one claimed occurrence: a run, a recorded skip or
// miss, a deferral, or another attempt later.
func (s *ScanScheduler) startOccurrence(c scan.ScheduleClaim) {
	ctx, cancel := context.WithTimeout(s.ctx, scheduleStartTimeout)
	defer cancel()

	sc, err := s.store.GetByTenantAndID(ctx, c.TenantID, c.ScanID)
	if errors.Is(err, shared.ErrNotFound) {
		return // deleted meanwhile
	}
	if err != nil {
		s.logger.Error("failed to load a due scan", logKeyScanID, c.ScanID.String(), "error", logger.SanitizeError(err))
		s.postpone(ctx, c, retryDelay(c.Attempt))
		return
	}
	if sc.NextRunAt == nil || !sc.NextRunAt.Equal(c.Occurrence) {
		return // rescheduled or paused meanwhile: the occurrence is gone
	}
	if sc.SettingsUnreadable != "" {
		s.parkUnreadable(ctx, sc, c)
		return
	}
	// Fixed before the start: an occurrence that comes due while this one
	// starts is the next one, not lost.
	next := sc.CalculateNextRunAt()

	if c.HasRun {
		// The replica that started it died before it moved the schedule on.
		metrics.ScanScheduleOutcomes.WithLabelValues("duplicate_occurrence").Inc()
		s.logger.Info("scheduled run not started again: this occurrence already has a run",
			logKeyScanID, sc.ID.String(), "scheduled_for", c.Occurrence)
		s.advance(ctx, sc, c, next)
		return
	}
	now := time.Now()
	if isMisfire(sc, c.Occurrence, s.upSince(c), now) {
		s.missOccurrence(ctx, sc, c, next)
		return
	}
	if c.Attempt > maxStartAttempts {
		// Every attempt ended without a word: the start takes its replica
		// down. It is not tried again.
		s.giveUp(ctx, sc, c, next, errScheduledStartFailed)
		return
	}

	occurrence := c.Occurrence
	_, err = s.start(ctx, TriggerScanExecInput{
		TenantID: c.TenantID.String(),
		ScanID:   c.ScanID.String(),
		Context: map[string]any{
			"triggered_by": "scheduler",
			"scheduled_at": now.Unix(),
		},
		TriggerType:   scanworkflow.TriggerTypeSchedule,
		SkipIfRunning: true,
		// The run records the occurrence it serves; a second run for the
		// same occurrence is refused by UNIQUE(scan_id, scheduled_for).
		ScheduledFor: &occurrence,
	})
	s.settle(ctx, sc, c, next, now, err)
}

// settle stores what the start of c came to; err is TriggerScan's answer.
func (s *ScanScheduler) settle(ctx context.Context, sc *scan.Scan, c scan.ScheduleClaim, next *time.Time, startedAt time.Time, err error) {
	if err == nil {
		s.recordStarted(ctx, sc, c, next, startedAt)
		return
	}
	if errors.Is(err, scanrun.ErrOccurrenceAlreadyRun) {
		// Nothing to record: that run is real.
		metrics.ScanScheduleOutcomes.WithLabelValues("duplicate_occurrence").Inc()
		s.logger.Info("scheduled run skipped: this occurrence already has a run",
			logKeyScanID, sc.ID.String(), "scheduled_for", c.Occurrence)
		s.advance(ctx, sc, c, next)
		return
	}
	if we := AsWindowDefer(err); we != nil {
		// No target of the scan may be scanned now (scan windows): the
		// occurrence is deferred to the next opening, not skipped.
		s.deferToWindow(ctx, sc, c, we)
		return
	}
	if errors.Is(err, scope.ErrDerivedUnavailable) {
		// Nothing was sent and nothing is wrong with the scan: the
		// occurrence runs a little later (the blocked run says why).
		s.deferScopeCheck(ctx, sc, c, next, time.Now().Add(scanrun.ScopeCheckRetry))
		return
	}
	if errors.Is(err, ErrScanRunInProgress) {
		// Overlap policy (D4): skip this occurrence and say so. Not recorded in
		// last_run_status, which belongs to the run that is still going.
		// Audited first: a crash in between repeats the entry, never loses it.
		metrics.ScanScheduleOutcomes.WithLabelValues("skipped_overlap").Inc()
		s.logger.Info("scheduled run skipped: the previous run is still active",
			logKeyScanID, sc.ID.String(), "scan_name", logger.SanitizeValue(sc.Name), "next_run_at", next)
		sctx, cancel := settleContext(ctx)
		defer cancel()
		s.scanService.recordScheduledOutcome(sctx, sc, "Scheduled run skipped: the previous run is still active", err)
		s.settled(sc)(s.store.SkipOccurrence(sctx, c, next))
		return
	}

	s.logger.Error("failed to trigger scan",
		logKeyScanID, sc.ID.String(),
		"scan_name", logger.SanitizeValue(sc.Name),
		"attempt", c.Attempt,
		"error", logger.SanitizeError(err),
	)
	var started *runStartError
	_, _, refused := refusal(err)
	if !refused && !errors.As(err, &started) {
		// An internal failure before any run existed: nothing says it to
		// the scan's owner, and it may pass. Try again.
		s.retry(ctx, sc, c, next, err)
		return
	}
	// A refusal (e.g. NO_SENSOR_AVAILABLE) is already a blocked run of the
	// scan, with its reason, recorded by TriggerScan: the scan shows it
	// as its last run instead of looking as if it had not run yet.
	// Also in the audit log, with the reason.
	if !s.advance(ctx, sc, c, next) {
		// The run could not be recorded, so the refusal is said nowhere.
		s.retry(ctx, sc, c, next, err)
		return
	}
	metrics.ScanScheduleOutcomes.WithLabelValues("failed").Inc()
	sctx, cancel := settleContext(ctx)
	defer cancel()
	s.scanService.recordScheduledOutcome(sctx, sc, "Scheduled run could not start: "+err.Error(), err)
}

// recordStarted moves the schedule on after a start.
func (s *ScanScheduler) recordStarted(ctx context.Context, sc *scan.Scan, c scan.ScheduleClaim, next *time.Time, startedAt time.Time) {
	s.advance(ctx, sc, c, next)
	sctx, cancel := settleContext(ctx)
	defer cancel()
	// A later scheduled run has started: the misfire note is history.
	s.clearMisfire(sctx, sc)

	metrics.ScansScheduled.WithLabelValues().Inc()
	metrics.ScanScheduleOutcomes.WithLabelValues("triggered").Inc()
	metrics.ScanScheduleStartDelay.Observe(max(startedAt.Sub(c.Occurrence), 0).Seconds())

	if followingDue(sc, c.Occurrence, startedAt) {
		// No catch-up: the occurrences that passed while this one waited
		// are served by this run. Said once, so none is missing unexplained.
		s.scanService.logAudit(sctx, AuditContext{TenantID: sc.TenantID.String()},
			NewSuccessEvent(audit.ActionScanConfigTriggered, audit.ResourceTypeScanConfig, sc.ID.String()).
				WithResourceName(sc.Name).
				WithMessage(fmt.Sprintf("Scheduled run for %s started late, because the scheduler was busy. It also stands for the later scheduled times up to its start",
					c.Occurrence.UTC().Format(time.RFC3339))).
				WithMetadata("trigger_type", "schedule").
				WithMetadata("scheduled_for", c.Occurrence.UTC().Format(time.RFC3339)).
				WithMetadata("started_at", startedAt.UTC().Format(time.RFC3339)))
	}
	s.logger.Info("scan triggered by scheduler",
		logKeyScanID, sc.ID.String(),
		"scan_name", logger.SanitizeValue(sc.Name),
		"next_run_at", next,
	)
}

// settleContext is the context of the writes that store an outcome: they are
// made even when the start was canceled or ran out of time.
func settleContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), scheduleSettleTimeout)
}

// settled takes the result of a write on a claim of sc and reports whether it
// settled the occurrence. A failed write leaves the occurrence due: its claim
// runs out and it is taken again.
func (s *ScanScheduler) settled(sc *scan.Scan) func(bool, error) bool {
	return func(ok bool, err error) bool {
		if err != nil {
			s.logger.Error("failed to settle a scheduled occurrence; it will be taken again",
				logKeyScanID, sc.ID.String(), "error", logger.SanitizeError(err))
		}
		return ok && err == nil
	}
}

// advance moves the schedule to next when the occurrence has its run, and
// reports whether it has one.
func (s *ScanScheduler) advance(ctx context.Context, sc *scan.Scan, c scan.ScheduleClaim, next *time.Time) bool {
	sctx, cancel := settleContext(ctx)
	defer cancel()
	return s.settled(sc)(s.store.AdvanceServed(sctx, c, next))
}

// retryDelay is how long an occurrence whose attempt-th start failed waits:
// 1, 2, 4, 8 minutes, then 8.
func retryDelay(attempt int) time.Duration {
	return time.Minute << min(max(attempt-1, 0), 3)
}

// postpone keeps the occurrence due and out of the way for delay. A start
// that Stop canceled is given back at once and does not count.
func (s *ScanScheduler) postpone(ctx context.Context, c scan.ScheduleClaim, delay time.Duration) {
	sctx, cancel := settleContext(ctx)
	defer cancel()
	var err error
	if s.ctx.Err() != nil {
		_, err = s.store.ReleaseOccurrence(sctx, c)
	} else {
		_, err = s.store.RetryOccurrence(sctx, c, delay)
	}
	if err != nil {
		s.logger.Error("failed to postpone a scheduled occurrence; its claim runs out instead",
			logKeyScanID, c.ScanID.String(), "error", logger.SanitizeError(err))
	}
}

// retry postpones the occurrence after a failed start, or gives it up after
// the last attempt.
func (s *ScanScheduler) retry(ctx context.Context, sc *scan.Scan, c scan.ScheduleClaim, next *time.Time, cause error) {
	if c.Attempt >= maxStartAttempts && s.ctx.Err() == nil {
		s.giveUp(ctx, sc, c, next, cause)
		return
	}
	metrics.ScanScheduleOutcomes.WithLabelValues("retry").Inc()
	s.postpone(ctx, c, retryDelay(c.Attempt))
}

// giveUp records an occurrence that cannot be started as a blocked run. The
// cause is logged by the caller; the run names no internals.
func (s *ScanScheduler) giveUp(ctx context.Context, sc *scan.Scan, c scan.ScheduleClaim, next *time.Time, cause error) {
	sctx, cancel := settleContext(ctx)
	defer cancel()
	occurrence := c.Occurrence
	refused := errScheduledStartFailed
	if _, _, ok := refusal(cause); ok {
		_ = errors.As(cause, &refused)
	}
	s.scanService.recordBlockedRun(sctx, sc, TriggerScanExecInput{ScheduledFor: &occurrence},
		scanworkflow.TriggerTypeSchedule, refused)
	if !s.advance(ctx, sc, c, next) {
		s.postpone(ctx, c, retryDelay(c.Attempt))
		return
	}
	s.scanService.refreshRunSummary(sctx, sc)
	metrics.ScanScheduleOutcomes.WithLabelValues("failed").Inc()
	s.scanService.recordScheduledOutcome(sctx, sc, "Scheduled run could not start: "+refused.Message, refused)
}

// upSince is since when the scheduler could have started c: since a
// scheduler has been running, and the organization is active.
func (s *ScanScheduler) upSince(c scan.ScheduleClaim) time.Time {
	s.watchMu.RLock()
	since := s.watchedSince
	s.watchMu.RUnlock()
	if c.ActiveSince != nil && c.ActiveSince.After(since) {
		since = *c.ActiveSince
	}
	return since
}

// isMisfire reports whether occurrence was missed and is not to be run late:
// its time passed while nothing could start it (before upSince) and the
// schedule's following occurrence is due too. An occurrence that came due
// while the scheduler was running only waited for its turn: it runs.
func isMisfire(sc *scan.Scan, occurrence, upSince, now time.Time) bool {
	// A one-off run has no following occurrence: it misfires once it is
	// later than OnceMisfireGrace, whatever the cause, so it never starts at
	// a time nobody chose.
	if sc.ScheduleType == scan.ScheduleOnce {
		return now.Sub(occurrence) > scan.OnceMisfireGrace
	}
	return occurrence.Before(upSince) && followingDue(sc, occurrence, now)
}

// followingDue reports whether occurrence is more than one interval late at
// now: the following one (at least MinScheduleInterval later) is due too.
func followingDue(sc *scan.Scan, occurrence, now time.Time) bool {
	following := sc.OccurrenceAfter(occurrence.Add(scan.MinScheduleInterval - time.Second))
	return following != nil && !following.After(now)
}

// reportInertScheduledScans logs any active scan that declares a schedule but
// has no next_run_at.
//
// Such a scan is silently unreachable: ClaimDueScans requires
// next_run_at IS NOT NULL, so it is never selected, never runs, and never
// errors — while every screen still labels it "daily" or "weekly". Nothing in
// the system said so until this call existed.
//
// Reported, not repaired — see CountScheduledWithoutNextRun for why filling the
// field in automatically is the wrong move.
func (s *ScanScheduler) reportInertScheduledScans() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	count, names, err := s.store.CountScheduledWithoutNextRun(ctx)
	if err != nil {
		s.logger.Error("failed to check for inert scheduled scans", "error", err)
		return
	}
	if count == 0 {
		return
	}

	s.logger.Warn("scans declare a schedule but have no next_run_at, so they will never run; "+
		"re-save each one to recompute it",
		"count", count, "scans", names)
}

// parkUnreadable takes a scan whose stored settings cannot be read out of the
// schedule instead of running it with guessed settings: its next run is
// cleared and the missed occurrence is recorded with the reason
// settings_unreadable (shown on the scan; the start-up warning lists scans
// with a schedule and no next run). Saving the scan again recomputes the
// next run.
func (s *ScanScheduler) parkUnreadable(ctx context.Context, sc *scan.Scan, c scan.ScheduleClaim) {
	sctx, cancel := settleContext(ctx)
	defer cancel()
	if s.settled(sc)(s.store.MissOccurrence(sctx, c, nil, scan.MissReasonSettingsUnreadable)) {
		s.logger.Warn("scheduled scan taken out of the schedule: its stored settings cannot be read; save it again",
			logKeyScanID, sc.ID.String(), "tenant_id", sc.TenantID.String(), "field", sc.SettingsUnreadable)
	}
}

// deferScopeCheck moves the scan's next run to until, unless its schedule
// comes first.
func (s *ScanScheduler) deferScopeCheck(ctx context.Context, sc *scan.Scan, c scan.ScheduleClaim, next *time.Time, until time.Time) {
	metrics.ScanScheduleOutcomes.WithLabelValues("deferred_scope_check").Inc()
	if next != nil && next.Before(until) {
		until = *next
	}
	sctx, cancel := settleContext(ctx)
	defer cancel()
	if !s.settled(sc)(s.store.SkipOccurrence(sctx, c, &until)) {
		return // the scan changed meanwhile, or the write failed (logged)
	}
	s.logger.Warn("scheduled run deferred: its scope check could not be made",
		logKeyScanID, sc.ID.String(), "until", until.UTC().Format(time.RFC3339))
}

// deferToWindow moves the scan's next run to the next opening of its
// targets' scan windows. Several occurrences inside one closed period become
// one run at the opening; the schedule continues from there.
func (s *ScanScheduler) deferToWindow(ctx context.Context, sc *scan.Scan, c scan.ScheduleClaim, we *WindowDeferError) {
	metrics.ScanScheduleOutcomes.WithLabelValues("deferred_window").Inc()
	sctx, cancel := settleContext(ctx)
	defer cancel()
	if !s.settled(sc)(s.store.SkipOccurrence(sctx, c, &we.Until)) {
		return // the scan changed meanwhile, or the write failed (logged)
	}
	windows := make([]string, 0, len(we.Blocking))
	for _, b := range we.Blocking {
		windows = append(windows, b.Name)
	}
	until := we.Until.UTC().Format(time.RFC3339)
	s.logger.Info("scheduled run deferred to its scan window", logKeyScanID, sc.ID.String(), "until", logger.SanitizeValue(until))
	s.scanService.logAudit(sctx, AuditContext{TenantID: sc.TenantID.String()},
		NewSuccessEvent(audit.ActionScanWindowDeferred, audit.ResourceTypeScanConfig, sc.ID.String()).
			WithResourceName(sc.Name).
			WithMessage(fmt.Sprintf("Scheduled run deferred to %s: no target may be scanned before then (scan windows)", until)).
			WithMetadata("windows", windows).
			WithMetadata("deferred_until", until))
}
