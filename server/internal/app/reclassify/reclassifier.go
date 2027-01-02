// Package reclassify recomputes the priority class and SLA deadline of open
// findings from the durable finding-priority queue
// (docs/architecture/scoring-versions.md).
//
// Forward only: a pass reads the open findings of a queued asset, never a
// closed one, so a closed finding keeps the class, reason and deadline it had
// when it was closed and closed-period metrics never change after the fact.
package reclassify

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// PriorityClassifier is the narrow surface the reclassifier needs from
// PriorityClassificationService. The batch path re-reads EPSS and KEV from
// the trusted catalogs, so a pass also applies intel that changed since the
// finding was ingested.
type PriorityClassifier interface {
	EnrichAndClassifyBatch(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding, assets map[shared.ID]*asset.Asset) error
}

// controlRuleMarker marks a pass of an organization whose controls stopped
// lowering priority and whose findings are not queued for it yet.
type controlRuleMarker interface {
	ControlRuleContext(ctx context.Context, tenantID shared.ID) context.Context
}

// SLARecomputer recomputes a finding's SLA deadline from its (possibly just
// changed) priority class. Implemented by *sla.Applier.
type SLARecomputer interface {
	ApplyBatch(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding) error
}

// PriorityWriter persists what a pass computed, only on findings that are
// still open and only the columns the pass owns (no lost update of a
// concurrent status or assignee change).
type PriorityWriter interface {
	SavePriorities(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding) (int, error)
}

// FindingStore is what a pass reads and, without a PriorityWriter, writes.
type FindingStore interface {
	// ListOpenByAssetAfter returns up to limit open findings of the asset in
	// id order, starting behind the id after (the zero id: from the start).
	ListOpenByAssetAfter(ctx context.Context, tenantID, assetID, after shared.ID, limit int) ([]*vulnerability.Finding, error)
	// ListUnrankedByAssetAfter leaves out the findings whose priority version
	// is model or newer.
	ListUnrankedByAssetAfter(ctx context.Context, tenantID, assetID, after shared.ID, model int64, limit int) ([]*vulnerability.Finding, error)
	Update(ctx context.Context, f *vulnerability.Finding) error
}

// Defaults of one worker pass.
const (
	DefaultQueueBatch = 200 // assets claimed per pass
	DefaultPerTenant  = 50  // at most this many of one tenant per pass
)

// Reclassifier drains the finding-priority queue.
type Reclassifier struct {
	findings   FindingStore
	assets     asset.Repository
	classifier PriorityClassifier
	sla        SLARecomputer
	queue      scoring.PriorityQueue
	versions   scoring.VersionRepository
	summaries  SummaryPublisher
	writer     PriorityWriter
	logger     *logger.Logger
	// Page size for the open findings of one asset.
	perPage int
}

// NewReclassifier wires deps.
func NewReclassifier(
	findings FindingStore,
	assets asset.Repository,
	classifier PriorityClassifier,
	log *logger.Logger,
) *Reclassifier {
	if log == nil {
		log = logger.NewNop()
	}
	return &Reclassifier{
		findings:   findings,
		assets:     assets,
		classifier: classifier,
		logger:     log.With("component", "reclassifier"),
		perPage:    500,
	}
}

// SetSLARecomputer wires the SLA-deadline recomputer run after a finding is
// reclassified. Optional: nil leaves deadlines unchanged.
func (r *Reclassifier) SetSLARecomputer(s SLARecomputer) {
	r.sla = s
}

// SummaryPublisher sends the one notification of a scoring change.
type SummaryPublisher interface {
	// PublishScoringSummaryInTx writes the summary's notification inside tx,
	// the transaction that marks the summary notified.
	PublishScoringSummaryInTx(ctx context.Context, tx *sql.Tx, s scoring.ChangeSummary) error
}

// SetSummaryPublisher wires the scoring change summary notification.
func (r *Reclassifier) SetSummaryPublisher(p SummaryPublisher) {
	r.summaries = p
}

// SetQueue wires the durable queue and the version source.
func (r *Reclassifier) SetQueue(q scoring.PriorityQueue, v scoring.VersionRepository) {
	r.queue = q
	r.versions = v
}

// SetWriter wires the narrow priority writer. Without one the pass falls
// back to the finding repository's full update.
func (r *Reclassifier) SetWriter(w PriorityWriter) {
	r.writer = w
}

// saveAll persists changed findings and returns those it saved: through the
// narrow writer in one batch, or else one full update each. The first error
// is kept in *failed (the pass reports it and the asset is queued again).
func (r *Reclassifier) saveAll(ctx context.Context, tenantID shared.ID, changed []*vulnerability.Finding, failed *error) []*vulnerability.Finding {
	if len(changed) == 0 {
		return nil
	}
	if r.writer != nil {
		if _, err := r.writer.SavePriorities(ctx, tenantID, changed); err != nil {
			r.logger.Warn("persist reclassified findings failed", "findings", len(changed), "error", err)
			if *failed == nil {
				*failed = fmt.Errorf("persist findings: %w", err)
			}
			return nil
		}
		return changed
	}
	saved := make([]*vulnerability.Finding, 0, len(changed))
	for _, f := range changed {
		if err := r.findings.Update(ctx, f); err != nil {
			r.logger.Warn("persist reclassified finding failed", "finding_id", f.ID().String(), "error", err)
			if *failed == nil {
				*failed = fmt.Errorf("persist finding: %w", err)
			}
			continue
		}
		saved = append(saved, f)
	}
	return saved
}

// ProcessQueue claims up to limit queued assets (tenant-fair) and recomputes
// their open findings, one asset at a time, tenants taking turns. From
// startUntil on (zero: no limit) it starts no further asset, but always runs
// at least one, so a pass makes progress; a pass of a new model then stops
// after the page it is on. An asset that failed, was cut off, stopped or was
// not started is queued again; a finished one is not.
func (r *Reclassifier) ProcessQueue(ctx context.Context, limit, perTenant int, startUntil time.Time) (scoring.QueueResult, error) {
	var res scoring.QueueResult
	if r.queue == nil || r.findings == nil || r.assets == nil || r.classifier == nil {
		return res, nil
	}
	items, err := r.queue.Claim(ctx, limit, perTenant)
	if err != nil {
		return res, err
	}
	res.Claimed = len(items)
	items = inTurns(items)

	var (
		errs     []error
		versions = map[shared.ID]int64{} // read once per tenant, before its first asset
		again    = map[shared.ID][]scoring.QueueItem{}
	)
	for i, it := range items {
		if ctx.Err() != nil || (i > 0 && !startUntil.IsZero() && time.Now().After(startUntil)) {
			for _, rest := range items[i:] {
				again[rest.TenantID] = append(again[rest.TenantID], rest)
			}
			if err := ctx.Err(); err != nil {
				errs = append(errs, err)
			}
			break
		}
		p := &pass{item: it, stopAt: startUntil}
		if err := r.processItem(ctx, p, versions); err != nil {
			errs = append(errs, fmt.Errorf("tenant %s asset %s: %w", it.TenantID, it.AssetID, err))
			p.next = p.unfinished()
		}
		if p.next != nil {
			again[it.TenantID] = append(again[it.TenantID], *p.next)
		}
		res.Checked += p.checked
		res.Changed += p.changed
		if ierr := r.recordImpact(ctx, p); ierr != nil {
			errs = append(errs, fmt.Errorf("tenant %s: %w", it.TenantID, ierr))
		}
	}
	// Before the summaries: a change with an asset still queued has not
	// drained.
	for tenantID, rest := range again {
		if err := r.requeue(ctx, tenantID, rest); err != nil {
			errs = append(errs, fmt.Errorf("tenant %s requeue: %w", tenantID, err))
		}
	}
	if err := r.publishDrainedSummaries(ctx); err != nil {
		errs = append(errs, err)
	}
	return res, errors.Join(errs...)
}

// pass is the recompute of one claimed asset.
type pass struct {
	item    scoring.QueueItem
	version int64 // read before anything is computed
	// rest: a pass of a new model (item.Model) that reads only the findings
	// the model has not ranked, so what an earlier run ranked is kept.
	rest   bool
	stopAt time.Time // a rest pass stops after the page that passes it

	impact           scoring.ChangeImpact // stored, not yet in the summary of the change
	checked, changed int                  // of the whole pass
	next             *scoring.QueueItem   // what to queue when the pass is over
}

// unfinished is the item of an asset that must be computed again, at the back:
// it must not hold up the others.
func (p *pass) unfinished() *scoring.QueueItem {
	it := p.item
	it.EnqueuedAt = time.Time{}
	if p.rest {
		it.Reason = scoring.ReasonModelRest
	}
	return &it
}

// afterPassTimeout bounds the writes that must still happen when the time of
// the pass itself is over.
const afterPassTimeout = 10 * time.Second

func (r *Reclassifier) requeue(ctx context.Context, tenantID shared.ID, items []scoring.QueueItem) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterPassTimeout)
	defer cancel()
	return r.queue.Requeue(ctx, tenantID, items)
}

// recordImpact adds what the pass did to the asset and has not recorded yet to
// the summary of the scoring change that queued it, also when the asset was cut
// off: what it changed is stored, and the next pass sees those findings
// unchanged.
func (r *Reclassifier) recordImpact(ctx context.Context, p *pass) error {
	change := p.item.ScoringChangeID
	if change == nil || *change <= 0 || p.impact.Empty() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterPassTimeout)
	defer cancel()
	if err := r.queue.RecordImpact(ctx, p.item.TenantID, *change, p.impact); err != nil {
		return err
	}
	p.impact = scoring.ChangeImpact{}
	return nil
}

// processItem recomputes one claimed asset. The findings of an asset queued
// by a scoring change are recomputed without per-finding events: the change
// sends one summary.
func (r *Reclassifier) processItem(ctx context.Context, p *pass, versions map[shared.ID]int64) error {
	release, ok, err := r.queue.LockAsset(ctx, p.item.AssetID)
	if err != nil {
		return err
	}
	if !ok { // another server is at it, maybe with older inputs: after it
		p.next = p.unfinished()
		return nil
	}
	defer release()

	tenantID := p.item.TenantID
	version, ok := versions[tenantID]
	if !ok {
		if version, err = r.currentVersion(ctx, tenantID); err != nil {
			return err
		}
		versions[tenantID] = version
	}
	p.version = version
	resumed := false
	if m := p.item.Model; m != nil {
		ctx = scoring.WithModelChange(ctx, *m)
		if !m.Closed {
			// Whatever queued it, the new model is what this pass applies first.
			p.item.ScoringChangeID = &m.ID
			// A stamp below the model would not mark a finding as ranked.
			if p.rest = version >= m.ID; p.rest {
				if resumed, err = r.queue.AnyRanked(ctx, tenantID, p.item.AssetID, m.ID, math.MaxInt64); err != nil {
					return err
				}
			}
		}
	}
	if id := p.item.ScoringChangeID; id != nil && *id > 0 {
		ctx = finding.WithCoalescedChangeEvents(ctx)
		if p.item.ChangeSource == scoring.SourceControlRule {
			ctx = scoring.WithControlRule(ctx)
		}
	}
	if m, ok := r.classifier.(controlRuleMarker); ok {
		ctx = m.ControlRuleContext(ctx, tenantID)
	}
	if err := r.reclassifyAsset(ctx, p); err != nil || p.next != nil || !resumed {
		return err
	}
	// The rest is ranked. An event since the first run also concerns the
	// findings this pass did not read, and its queue row may be the one this
	// pass took: one ordinary pass over the whole asset.
	p.next, err = r.fullPass(ctx, p)
	return err
}

// fullPass is the ordinary pass that follows the last one of a new model. A
// change of the organization's settings since the first run is announced as
// that change.
func (r *Reclassifier) fullPass(ctx context.Context, p *pass) (*scoring.QueueItem, error) {
	it := &scoring.QueueItem{TenantID: p.item.TenantID, AssetID: p.item.AssetID, Reason: scoring.ReasonReconcile}
	if p.version > p.item.Model.ID {
		stale, err := r.queue.AnyRanked(ctx, it.TenantID, it.AssetID, p.item.Model.ID, p.version)
		if err != nil {
			return nil, err
		}
		if stale {
			it.Reason, it.ScoringChangeID = scoring.ReasonScoringChange, &p.version
		}
	}
	return it, nil
}

// inTurns orders claimed items oldest first within a tenant, the tenants
// taking turns (the one waiting longest first), so a tenant with a large
// backlog cannot use up the time of a pass.
func inTurns(items []scoring.QueueItem) []scoring.QueueItem {
	items = slices.Clone(items)
	slices.SortStableFunc(items, func(a, b scoring.QueueItem) int { return a.EnqueuedAt.Compare(b.EnqueuedAt) })
	turn := make(map[shared.ID]int)
	turns := make([][]scoring.QueueItem, 0, len(items))
	for _, it := range items {
		n := turn[it.TenantID]
		turn[it.TenantID]++
		if n == len(turns) {
			turns = append(turns, nil)
		}
		turns[n] = append(turns[n], it)
	}
	return slices.Concat(turns...)
}

// publishDrainedSummaries sends one notification per scoring change whose
// recompute has drained for a tenant. Each is enqueued in the transaction
// that marks it notified; one that fails to enqueue stays pending and is
// retried on the next pass (logged, not returned: it must not requeue the
// pass's assets).
func (r *Reclassifier) publishDrainedSummaries(ctx context.Context) error {
	var send scoring.SummarySender
	if r.summaries != nil {
		send = r.summaries.PublishScoringSummaryInTx
	}
	if _, err := r.queue.ClaimDrainedSummaries(ctx, 50, send); err != nil {
		r.logger.Warn("scoring change summaries not sent; retried on the next pass", "error", err)
	}
	return nil
}

// QueueStats returns the queue depth and the oldest due row's age.
func (r *Reclassifier) QueueStats(ctx context.Context) (scoring.QueueStats, error) {
	if r.queue == nil {
		return scoring.QueueStats{}, nil
	}
	return r.queue.Stats(ctx)
}

// EnqueueReconcile queues stale findings now and every other open finding
// after delay.
func (r *Reclassifier) EnqueueReconcile(ctx context.Context, delay time.Duration) (int64, error) {
	if r.queue == nil {
		return 0, nil
	}
	return r.queue.EnqueueReconcile(ctx, delay)
}

// currentVersion is the version a pass stamps: 0 without a version source.
func (r *Reclassifier) currentVersion(ctx context.Context, tenantID shared.ID) (int64, error) {
	if r.versions == nil {
		return 0, nil
	}
	return r.versions.CurrentVersion(ctx, tenantID, scoring.KindFindingPriority)
}

// reclassifyAsset recomputes the open findings of one asset page by page and
// stamps each page, once it is stored, with the version read before computing:
// a change that lands during the pass leaves an older stamp, so the findings
// are computed again (a stamp is never newer than the inputs it was computed
// with).
//
// With an error the asset is unfinished and must be computed again. The impact
// holds what was stored, which happens once: the next pass finds those findings
// unchanged. A rest pass counts a finding as checked when it is stamped, since
// no later pass of the model reads it; any other pass reads every finding again,
// so the one that finishes the asset counts them.
func (r *Reclassifier) reclassifyAsset(ctx context.Context, p *pass) error {
	tenantID, assetID := p.item.TenantID, p.item.AssetID
	a, err := r.assets.GetByID(ctx, tenantID, assetID)
	if err != nil {
		// Asset gone: its findings are cleaned by lifecycle jobs.
		if errors.Is(err, shared.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("load asset: %w", err)
	}
	var (
		assets   = map[shared.ID]*asset.Asset{a.ID(): a}
		computed int
		failed   error
		after    shared.ID
	)
	for {
		// Each page starts behind the last finding read, not at a row
		// number: the pass changes classes and others close findings
		// meanwhile, and neither may move an unread finding out of reach.
		page, err := r.nextPage(ctx, p, after)
		if err != nil {
			return fmt.Errorf("list findings: %w", err)
		}
		if len(page) == 0 {
			break
		}
		after = page[len(page)-1].ID()
		n, err := r.reclassifyPage(ctx, p, assets, page, &failed)
		if err != nil {
			return err
		}
		computed += n
		if p.rest {
			p.checked += n
			p.impact.Checked += n
			// Per page, so a process that dies loses no count of what it stamped.
			// What cannot be recorded now is recorded with the next page.
			if err := r.recordImpact(ctx, p); err != nil {
				r.logger.Warn("record scoring change impact failed; retried", "asset_id", assetID.String(), "error", err)
			}
		}
		if len(page) < r.perPage {
			break
		}
		if p.rest && !p.stopAt.IsZero() && time.Now().After(p.stopAt) {
			p.next = p.unfinished()
			return failed
		}
	}
	if failed == nil && !p.rest {
		p.checked, p.impact.Checked = computed, computed
	}
	return failed
}

func (r *Reclassifier) nextPage(ctx context.Context, p *pass, after shared.ID) ([]*vulnerability.Finding, error) {
	if p.rest {
		return r.findings.ListUnrankedByAssetAfter(ctx, p.item.TenantID, p.item.AssetID, after, p.item.Model.ID, r.perPage)
	}
	return r.findings.ListOpenByAssetAfter(ctx, p.item.TenantID, p.item.AssetID, after, r.perPage)
}

// reclassifyPage computes, stores and stamps one page and returns how many
// findings it finished (stored or confirmed unchanged). A finding that could
// not be stored is not stamped; the pass goes on and reports it in *failed.
func (r *Reclassifier) reclassifyPage(ctx context.Context, p *pass, assets map[shared.ID]*asset.Asset, page []*vulnerability.Finding, failed *error) (int, error) {
	tenantID := p.item.TenantID
	open := make([]*vulnerability.Finding, 0, len(page))
	before := make(map[shared.ID]classSnapshot, len(page))
	for _, f := range page {
		// Defensive: the query already keeps closed findings out.
		if vulnerability.IsOpenStatus(f.Status()) {
			open = append(open, f)
			before[f.ID()] = snapshotOf(f)
		}
	}
	if err := r.classifier.EnrichAndClassifyBatch(ctx, tenantID, open, assets); err != nil {
		return 0, fmt.Errorf("classify: %w", err)
	}
	// The classifier knows nothing of how sure a version match is: apply
	// the matcher's own caps, or every pass would undo it.
	for _, f := range open {
		vulnerability.CapVersionMatchPriority(f)
	}
	complete := true
	if r.sla != nil {
		if err := r.sla.ApplyBatch(ctx, tenantID, open); err != nil {
			r.logger.Warn("sla recompute failed", "asset_id", p.item.AssetID.String(), "error", err)
			if p.item.Model != nil {
				// Only a pass of the new model counts a first deadline from the
				// change: without it the page is not finished.
				complete = false
				if *failed == nil {
					*failed = fmt.Errorf("deadlines of the new priority model: %w", err)
				}
			}
		}
	}
	// Rewriting an unchanged row costs a tuple in every findings index
	// for nothing: only a change is persisted, the page's changes in one
	// batch.
	computed := make([]shared.ID, 0, len(open))
	changed := make([]*vulnerability.Finding, 0, len(open))
	for _, f := range open {
		if snapshotOf(f) == before[f.ID()] {
			computed = append(computed, f.ID())
			continue
		}
		changed = append(changed, f)
	}
	moved := p.impact.Changed
	for _, f := range r.saveAll(ctx, tenantID, changed, failed) {
		computed = append(computed, f.ID())
		tallyChange(&p.impact, f.ID(), before[f.ID()], snapshotOf(f))
	}
	p.changed += p.impact.Changed - moved
	if !complete {
		return 0, nil
	}
	if r.queue != nil && p.version > 0 {
		if err := r.queue.StampVersion(ctx, tenantID, computed, p.version); err != nil {
			return 0, err
		}
	}
	return len(computed), nil
}

// classSnapshot is what a pass can change on a finding: the priority class
// and its reason, the derived reachability, the EPSS / KEV / feed
// exploitation enrichment and the
// SLA deadline and status recomputed from them.
type classSnapshot struct {
	class, reason string
	reachable     bool
	reachFrom     int
	epss          float64
	hasEPSS       bool
	kev           bool
	feed, feedSrc string
	slaDeadline   int64 // UnixNano; 0 = none
	slaStatus     vulnerability.SLAStatus
}

func snapshotOf(f *vulnerability.Finding) classSnapshot {
	s := classSnapshot{
		reason:    f.PriorityClassReason(),
		reachable: f.IsReachable(),
		reachFrom: f.ReachableFromCount(),
		kev:       f.IsInKEV(),
		feed:      f.ExploitFeed().Exploitation,
		feedSrc:   f.ExploitFeed().Source,
		slaStatus: f.SLAStatus(),
	}
	if pc := f.PriorityClass(); pc != nil {
		s.class = string(*pc)
	}
	if e := f.EPSSScore(); e != nil {
		s.epss, s.hasEPSS = *e, true
	}
	if d := f.SLADeadline(); d != nil {
		s.slaDeadline = d.UnixNano()
	}
	return s
}

// tallyChange counts one persisted change: a class move (a lower class string
// is a higher priority: P0 < P3) and a deadline that moved earlier.
func tallyChange(im *scoring.ChangeImpact, id shared.ID, before, after classSnapshot) {
	if before.class != after.class && before.class != "" {
		im.Changed++
		if after.class < before.class {
			im.Raised++
			if after.class == string(vulnerability.PriorityP0) {
				im.RaisedToP0++
				im.P0 = append(im.P0, id)
			}
		} else {
			im.Lowered++
		}
	}
	if before.slaDeadline != 0 && after.slaDeadline != 0 && after.slaDeadline < before.slaDeadline {
		im.DeadlinesTightened++
	}
}
