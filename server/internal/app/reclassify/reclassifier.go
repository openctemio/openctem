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
// at least one, so a pass makes progress. An asset that failed, was cut off
// or was not started is queued again; a finished one is not.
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
		if it.Model != nil && !it.Model.Closed {
			// Whatever queued it, the new model is what this pass applies first.
			it.ScoringChangeID = &it.Model.ID
		}
		impact, err := r.processItem(ctx, it, versions)
		res.Checked += impact.Checked
		res.Changed += impact.Changed
		if err != nil {
			errs = append(errs, fmt.Errorf("tenant %s asset %s: %w", it.TenantID, it.AssetID, err))
			it.EnqueuedAt = time.Time{} // to the back: it must not hold up the others
			again[it.TenantID] = append(again[it.TenantID], it)
		}
		if ierr := r.recordImpact(ctx, it, impact); ierr != nil {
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

// afterPassTimeout bounds the writes that must still happen when the time of
// the pass itself is over.
const afterPassTimeout = 10 * time.Second

func (r *Reclassifier) requeue(ctx context.Context, tenantID shared.ID, items []scoring.QueueItem) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterPassTimeout)
	defer cancel()
	return r.queue.Requeue(ctx, tenantID, items)
}

// recordImpact adds what the pass did to the asset to the summary of the
// scoring change that queued it, also when the asset was cut off: what it
// changed is stored, and the next pass sees those findings unchanged.
func (r *Reclassifier) recordImpact(ctx context.Context, it scoring.QueueItem, impact scoring.ChangeImpact) error {
	if it.ScoringChangeID == nil || *it.ScoringChangeID <= 0 || impact.Empty() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterPassTimeout)
	defer cancel()
	return r.queue.RecordImpact(ctx, it.TenantID, *it.ScoringChangeID, impact)
}

// processItem recomputes one claimed asset. The findings of an asset queued
// by a scoring change are recomputed without per-finding events: the change
// sends one summary.
func (r *Reclassifier) processItem(ctx context.Context, it scoring.QueueItem, versions map[shared.ID]int64) (scoring.ChangeImpact, error) {
	version, ok := versions[it.TenantID]
	if !ok {
		v, err := r.currentVersion(ctx, it.TenantID)
		if err != nil {
			return scoring.ChangeImpact{}, err
		}
		version, versions[it.TenantID] = v, v
	}
	if it.ScoringChangeID != nil && *it.ScoringChangeID > 0 {
		ctx = finding.WithCoalescedChangeEvents(ctx)
	}
	if it.Model != nil {
		ctx = scoring.WithModelChange(ctx, *it.Model)
	}
	return r.reclassifyAndStamp(ctx, it.TenantID, it.AssetID, version)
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

// reclassifyAndStamp recomputes one asset and stamps its findings with the
// version read before computing: a change that lands during the pass leaves
// an older stamp, so the findings are computed again (a stamp is never newer
// than the inputs it was computed with).
//
// With an error the asset is unfinished and must be computed again. Its impact then
// holds only what was stored, which happens once: the next pass finds those
// findings unchanged. The findings checked are counted by the pass that
// finishes the asset.
func (r *Reclassifier) reclassifyAndStamp(ctx context.Context, tenantID, assetID shared.ID, version int64) (scoring.ChangeImpact, error) {
	ids, impact, err := r.reclassifyAsset(ctx, tenantID, assetID)
	if err == nil && r.queue != nil && version > 0 {
		err = r.queue.StampVersion(ctx, tenantID, ids, version)
	}
	if err != nil {
		impact.Checked = 0
	}
	return impact, err
}

// reclassifyAsset recomputes the open findings of one asset. It returns the
// ids of the findings it computed (persisted or confirmed unchanged) and what
// changed.
func (r *Reclassifier) reclassifyAsset(ctx context.Context, tenantID, assetID shared.ID) ([]shared.ID, scoring.ChangeImpact, error) {
	var impact scoring.ChangeImpact
	a, err := r.assets.GetByID(ctx, tenantID, assetID)
	if err != nil {
		// Asset gone: its findings are cleaned by lifecycle jobs.
		if errors.Is(err, shared.ErrNotFound) {
			return nil, impact, nil
		}
		return nil, impact, fmt.Errorf("load asset: %w", err)
	}
	assets := map[shared.ID]*asset.Asset{a.ID(): a}

	var (
		computed []shared.ID
		failed   error
		after    shared.ID
	)
	for {
		// Each page starts behind the last finding read, not at a row
		// number: the pass changes classes and others close findings
		// meanwhile, and neither may move an unread finding out of reach.
		page, err := r.findings.ListOpenByAssetAfter(ctx, tenantID, assetID, after, r.perPage)
		if err != nil {
			return computed, impact, fmt.Errorf("list findings: %w", err)
		}
		if len(page) == 0 {
			break
		}
		after = page[len(page)-1].ID()
		open := make([]*vulnerability.Finding, 0, len(page))
		for _, f := range page {
			// Defensive: the query already keeps closed findings out.
			if vulnerability.IsOpenStatus(f.Status()) {
				open = append(open, f)
			}
		}
		before := make(map[shared.ID]classSnapshot, len(open))
		for _, f := range open {
			before[f.ID()] = snapshotOf(f)
		}
		if err := r.classifier.EnrichAndClassifyBatch(ctx, tenantID, open, assets); err != nil {
			return computed, impact, fmt.Errorf("classify: %w", err)
		}
		// The classifier knows nothing of how sure a version match is: apply
		// the matcher's own caps, or every pass would undo it.
		for _, f := range open {
			vulnerability.CapVersionMatchPriority(f)
		}
		if r.sla != nil {
			if err := r.sla.ApplyBatch(ctx, tenantID, open); err != nil {
				r.logger.Warn("sla recompute failed", "asset_id", assetID.String(), "error", err)
				if _, model := scoring.ModelChangeFrom(ctx); model && failed == nil {
					// Only a pass of the new model counts a first deadline from the
					// change: without it the asset is not finished.
					failed = fmt.Errorf("deadlines of the new priority model: %w", err)
				}
			}
		}
		// Rewriting an unchanged row costs a tuple in every findings index
		// for nothing: only a change is persisted, the page's changes in one
		// batch.
		changed := make([]*vulnerability.Finding, 0, len(open))
		for _, f := range open {
			if snapshotOf(f) == before[f.ID()] {
				computed = append(computed, f.ID())
				continue
			}
			changed = append(changed, f)
		}
		for _, f := range r.saveAll(ctx, tenantID, changed, &failed) {
			computed = append(computed, f.ID())
			tallyChange(&impact, f.ID(), before[f.ID()], snapshotOf(f))
		}
		if len(page) < r.perPage {
			break
		}
	}
	impact.Checked = len(computed)
	return computed, impact, failed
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
