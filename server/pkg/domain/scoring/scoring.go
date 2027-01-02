// Package scoring holds the versions of the scoring models and the queue
// that recomputes finding priorities when a model, a tenant's scoring
// settings or a score input changes (docs/architecture/scoring-versions.md).
//
// A version is the id of a scoring_changes row: a platform row per model
// version, a tenant row per change of the tenant's risk scoring settings,
// priority rules or SLA policies. Every computed asset risk score and
// finding priority stores the version it was computed with; a value with an
// older version is stale and is queued again. Closed findings are never
// recomputed: they keep the values they had when they were closed.
package scoring

import (
	"context"
	"database/sql"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Kind is what a scoring version applies to.
type Kind string

const (
	// KindAssetRisk is the asset risk score.
	KindAssetRisk Kind = "asset_risk"
	// KindFindingPriority is the finding priority class and its SLA deadline.
	KindFindingPriority Kind = "finding_priority"
)

// Model versions of this build. Bump one when a change to the code changes
// the values the model computes: the start-up registration records the new
// version and every open finding (or live asset) is recomputed once, in the
// background. No migration is needed.
const (
	RiskModelVersion     = 2
	PriorityModelVersion = 3
)

// ModelVersion returns this build's model version for a kind.
func ModelVersion(k Kind) int {
	if k == KindAssetRisk {
		return RiskModelVersion
	}
	return PriorityModelVersion
}

// ModelSummary is the change summary recorded for this build's model.
func ModelSummary(k Kind) string {
	if k == KindAssetRisk {
		return "Likelihood and impact asset risk model"
	}
	return "An asset that was reached from the internet counts as reachable for the priority of its findings, whatever its exposure says"
}

// Kinds lists every kind.
func Kinds() []Kind { return []Kind{KindAssetRisk, KindFindingPriority} }

// VersionRepository reads and registers scoring versions.
type VersionRepository interface {
	// CurrentVersion is the version a value of the tenant computed now by
	// this build must store.
	CurrentVersion(ctx context.Context, tenantID shared.ID, kind Kind) (int64, error)
	// RegisterModels records this build's model versions (idempotent).
	RegisterModels(ctx context.Context) error
}

// Queue reasons.
const (
	ReasonFindingChange = "finding_change"
	ReasonNewFinding    = "new_finding"
	ReasonAssetChange   = "asset_change"
	ReasonScoringChange = "scoring_change"
	ReasonIntel         = "intel"
	ReasonControl       = "control_change"
	ReasonAttribution   = "attribution"
	ReasonAITriage      = "ai_triage"
	ReasonReconcile     = "reconcile"
	// ReasonModelRest: a pass of a new platform model that did not reach the
	// end of the asset; the next one reads only what is left.
	ReasonModelRest = "model_rest"
)

// QueueItem is one claimed asset of the finding-priority queue.
type QueueItem struct {
	TenantID        shared.ID
	AssetID         shared.ID
	Reason          string
	ScoringChangeID *int64
	// ChangeSource is that change's source (SourceControlRule and others).
	ChangeSource string
	// EnqueuedAt is when the asset was queued: its place in the queue.
	EnqueuedAt time.Time
	// Model is set when the asset has an open finding from before this
	// build's model that the model has not ranked yet, whatever queued it, and
	// on a row its own unfinished pass put back (ReasonModelRest).
	Model *ModelChange
}

// ModelChange is a platform model version: its scoring change and when it
// was registered.
type ModelChange struct {
	ID int64
	At time.Time
	// Closed: its last summary is sent (MaxSummaries). Deadlines still count
	// from At, but a move is announced like on any other day.
	Closed bool
}

// MaxSummaries bounds the summaries of one scoring change to one organization:
// the first, and one more when findings moved after it. Without an end a
// finding that is never ranked would hold back single messages for ever.
const MaxSummaries = 2

type modelChangeKey struct{}

// WithModelChange marks a recompute caused by a new platform model.
func WithModelChange(ctx context.Context, c ModelChange) context.Context {
	return context.WithValue(ctx, modelChangeKey{}, c)
}

// ModelChangeFrom returns the platform model change behind a recompute.
func ModelChangeFrom(ctx context.Context) (ModelChange, bool) {
	c, ok := ctx.Value(modelChangeKey{}).(ModelChange)
	return c, ok
}

// QueueStats is the depth of the queue and the age of its oldest due row.
type QueueStats struct {
	Depth     int64
	OldestAge time.Duration
}

// QueueResult is what one worker pass did.
type QueueResult struct {
	Claimed int // assets taken from the queue
	Checked int // open findings whose priority was recomputed
	Changed int // findings whose stored priority or SLA deadline changed
}

// ChangeImpact is what a recompute did to open findings.
type ChangeImpact struct {
	Checked            int // open findings recomputed
	Changed            int // findings whose class moved
	Raised             int // moved to a higher priority
	RaisedToP0         int // of those, now P0
	Lowered            int // moved to a lower priority
	DeadlinesTightened int // SLA deadlines that moved earlier
	// P0 names the findings of RaisedToP0, for the list the summary links to.
	P0 []shared.ID
}

// Empty tells that nothing was recomputed or moved.
func (c ChangeImpact) Empty() bool {
	return c.Checked == 0 && c.Changed == 0 && c.DeadlinesTightened == 0
}

// Add sums o into c.
func (c *ChangeImpact) Add(o ChangeImpact) {
	c.Checked += o.Checked
	c.Changed += o.Changed
	c.Raised += o.Raised
	c.RaisedToP0 += o.RaisedToP0
	c.Lowered += o.Lowered
	c.DeadlinesTightened += o.DeadlinesTightened
	c.P0 = append(c.P0, o.P0...)
}

// ChangeSummary is the one notification a scoring change sends a tenant
// once its recompute has drained.
type ChangeSummary struct {
	TenantID shared.ID
	ChangeID int64
	Source   string
	Summary  string
	ChangeImpact
}

// PriorityQueue is the durable finding-priority queue: one row per asset,
// claimed fairly across tenants.
type PriorityQueue interface {
	// EnqueueAssets queues the given assets of the tenant; ids of another
	// tenant's assets are ignored.
	EnqueueAssets(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID, reason string) error
	// EnqueueTenant queues every asset of the tenant that has an open finding.
	EnqueueTenant(ctx context.Context, tenantID shared.ID, reason string) error
	// Claim removes up to limit due rows, at most perTenant per tenant.
	Claim(ctx context.Context, limit, perTenant int) ([]QueueItem, error)
	// Requeue puts claimed items of the tenant back with the reason, scoring
	// change and place they had (a zero EnqueuedAt: the back of the queue).
	// An asset queued again meanwhile keeps one row, with the earlier place.
	Requeue(ctx context.Context, tenantID shared.ID, items []QueueItem) error
	// Stats returns the queue depth and the oldest due row's age.
	Stats(ctx context.Context) (QueueStats, error)
	// EnqueueReconcile queues, for every tenant, the assets with open
	// findings: those with a stale or missing version now, the others after
	// delay (a safety net for inputs no trigger watches).
	EnqueueReconcile(ctx context.Context, delay time.Duration) (int64, error)
	// LockAsset keeps other servers from recomputing the asset until release
	// is called. ok is false when one of them does so now.
	LockAsset(ctx context.Context, assetID shared.ID) (release func(), ok bool, err error)
	// AnyRanked tells whether an open finding of the asset has a version from
	// from on and below before.
	AnyRanked(ctx context.Context, tenantID, assetID shared.ID, from, before int64) (bool, error)
	// StampVersion records the version the given open findings were computed
	// with. Closed findings are never stamped (they stay frozen).
	StampVersion(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID, version int64) error
	// RecordImpact adds a pass's counts to a scoring change's summary row.
	RecordImpact(ctx context.Context, tenantID shared.ID, changeID int64, impact ChangeImpact) error
	// ClaimDrainedSummaries hands up to limit summaries whose change has no
	// asset left in the queue to send, each in the transaction that marks it
	// notified: a summary whose send fails stays unmarked and is retried by
	// a later pass. Returns how many were marked.
	ClaimDrainedSummaries(ctx context.Context, limit int, send SummarySender) (int, error)
}

// SummarySender sends one scoring change summary inside tx (the transaction
// that marks it notified), typically by writing a notification outbox row.
type SummarySender func(ctx context.Context, tx *sql.Tx, s ChangeSummary) error

// LastModelChange is what the newest priority model did to an organization's
// open findings.
type LastModelChange struct {
	ChangeID int64
	At       time.Time
	// Finished: every finding is ranked and the summary is out.
	Finished bool
	ChangeImpact
	// Assets caused it, most urgent first: reached from the internet, not
	// public, with open findings. AssetsTotal counts those past the list too.
	// Both hold only what the caller may see.
	Assets      []ModelChangeAsset
	AssetsTotal int
	// Limited: the caller does not see every asset of the organization, so
	// the list can hold fewer than the counts say.
	Limited bool
}

// ModelChangeAsset is one asset behind a model change.
type ModelChangeAsset struct {
	ID           shared.ID
	Name         string
	Class        string // the most urgent class of its open findings
	OpenFindings int
	Exposure     string // as recorded, never public
}
