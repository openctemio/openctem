// Package assetdiscovery turns attack-surface growth into tenant
// notifications: newly discovered internet-facing assets, and existing assets
// a re-scan turned internet-facing. Each notice is an in-app
// `asset_discovered` notification, a `new_asset` outbox event (fanned out to
// the tenant's Slack/Teams/email/webhook/SIEM integrations that opted into
// it) and a notice to the owners of the assets.
//
// Discoveries are queued in the database and sent by a sweep, at most one
// notice per tenant and window, however large the run and however many API
// copies run. The first one of an idle tenant waits only the settle delay,
// which lets the ingest finish attributing the assets; later ones are sent
// together when the window closes. A restart loses nothing: what is queued is
// sent by whichever copy sweeps next. The in-app notice keeps the ids of its
// assets, so each reader sees the ones in their data scope.
package assetdiscovery

import (
	"context"
	"fmt"
	"net/url"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/internal/safego"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetnoticequeue"
	"github.com/openctemio/openctem/server/pkg/domain/edgeaddr"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/notification/assetnotice"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	// DefaultWindow is the per-tenant cool-down between two notices.
	DefaultWindow = 15 * time.Minute

	// defaultSettle is how long a queued asset waits before it is announced.
	defaultSettle = 30 * time.Second

	// sweepEvery is how often each copy looks for due tenants.
	sweepEvery = 10 * time.Second

	// sendTimeout bounds one sweep or one queue write.
	sendTimeout = 2 * time.Minute

	// ChangesURL is the UI "What changed" page (Discovery > What changed).
	ChangesURL = "/assets/changes"
)

// changesURL deep-links the "What changed" view that lists the notified assets.
func changesURL(count, exposed int) string {
	switch exposed {
	case 0:
		return ChangesURL + "?view=appeared&internet=true"
	case count:
		return ChangesURL + "?view=newly_exposed"
	default:
		return ChangesURL
	}
}

// assetsURL deep-links the inventory filtered to the internet-facing
// assets added in [since, until]: the assets of the notification, never the
// scan run that found them, and never an id list (it can be long).
func assetsURL(since, until time.Time) string {
	q := url.Values{}
	q.Set("internet_facing", "true")
	q.Set("first_seen_after", since.UTC().Truncate(time.Second).Format(time.RFC3339))
	q.Set("first_seen_before", until.UTC().Add(time.Second).Truncate(time.Second).Format(time.RFC3339))
	return AssetsPath + "?" + q.Encode()
}

// AssetsPath is the asset inventory.
const AssetsPath = "/assets"

type stepRunKey struct{}

// WithStepRun marks ctx as an ingest of a report from a scan task: the
// assets it creates were found by that step run's scan run. The ingest sets
// it from the bound command, never from the report body.
func WithStepRun(ctx context.Context, stepRunID *shared.ID) context.Context {
	if stepRunID == nil || stepRunID.IsZero() {
		return ctx
	}
	return context.WithValue(ctx, stepRunKey{}, *stepRunID)
}

func stepRunFrom(ctx context.Context) (shared.ID, bool) {
	id, ok := ctx.Value(stepRunKey{}).(shared.ID)
	return id, ok
}

// RunResolver finds the scan run a step run belongs to, inside the tenant:
// false for a step run or run of another tenant, or an unknown one.
type RunResolver interface {
	RunOfStepRun(ctx context.Context, tenantID, stepRunID shared.ID) (shared.ID, bool)
}

// SetRunResolver wires the lookup that lets a notification link to the run
// that found its assets. Without it the notification links to the changes
// view. Call before the notifier receives assets.
func (n *Notifier) SetRunResolver(r RunResolver) { n.runs = r }

// Enqueuer is the slice of outbox.Service the notifier needs.
type Enqueuer interface {
	Enqueue(ctx context.Context, params outbox.EnqueueParams) error
}

// InAppNotifier is the slice of the in-app notification service it needs.
type InAppNotifier interface {
	Notify(ctx context.Context, params notification.NotificationParams) error
}

// IsInternetFacing reports whether an asset is reachable from the internet.
func IsInternetFacing(a *asset.Asset) bool {
	return a.IsInternetFacing()
}

// sharedEdge names the provider when a is an address inside a range a
// provider publishes for a shared front end or edge.
func sharedEdge(a *asset.Asset) string {
	if a.Type() != asset.AssetTypeIPAddress {
		return ""
	}
	c := edgeaddr.Default()
	if c == nil {
		return ""
	}
	if r, ok := c.SharedFrontEnd(a.Name()); ok {
		return r.Provider
	}
	return ""
}

// Notifier queues internet-facing discoveries and sends the due notices.
type Notifier struct {
	queue  assetnoticequeue.Store
	outbox Enqueuer
	inApp  InAppNotifier
	window time.Duration
	settle time.Duration
	logger *logger.Logger
	runs   RunResolver
	// now is the clock (a test seam).
	now func() time.Time

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

// NewNotifier builds a notifier. Either sink may be nil (that channel is then
// skipped); window <= 0 uses DefaultWindow. Start runs the sweep.
func NewNotifier(queue assetnoticequeue.Store, o Enqueuer, inApp InAppNotifier, window time.Duration, log *logger.Logger) *Notifier {
	if window <= 0 {
		window = DefaultWindow
	}
	if log == nil {
		log = logger.NewNop()
	}
	return &Notifier{
		queue:  queue,
		outbox: o,
		inApp:  inApp,
		window: window,
		settle: defaultSettle,
		logger: log.With("service", "asset-discovery-notifier"),
		now:    time.Now,
	}
}

// SetSettle changes how long a queued asset waits. Call before Start.
func (n *Notifier) SetSettle(d time.Duration) { n.settle = d }

// Start sweeps for due notices until Stop.
func (n *Notifier) Start(ctx context.Context) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cancel != nil || n.queue == nil {
		return
	}
	ctx, n.cancel = context.WithCancel(ctx)
	n.done = make(chan struct{})
	done := n.done
	safego.Go(n.logger, "asset-discovery:sweep", func() {
		defer close(done)
		t := time.NewTicker(sweepEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_ = safego.Run(n.logger, "asset-discovery:tick", func() { n.Flush(ctx) })
			}
		}
	})
}

// Stop ends the sweep. Queued assets stay queued.
func (n *Notifier) Stop() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cancel == nil {
		return
	}
	n.cancel()
	<-n.done
	n.cancel = nil
}

// AssetsDiscovered is the ingest callback for newly created assets: it queues
// the internet-facing ones.
func (n *Notifier) AssetsDiscovered(ctx context.Context, tenantID shared.ID, assets []*asset.Asset) {
	n.publish(ctx, tenantID, assets, false)
}

// AssetsExposed is the ingest callback for existing assets a re-scan turned
// internet-facing. They share the tenant's window with new discoveries.
func (n *Notifier) AssetsExposed(ctx context.Context, tenantID shared.ID, assets []*asset.Asset) {
	n.publish(ctx, tenantID, assets, true)
}

func (n *Notifier) publish(ctx context.Context, tenantID shared.ID, assets []*asset.Asset, becameExposed bool) {
	if n.queue == nil {
		return
	}
	var runID shared.ID
	if n.runs != nil {
		if step, ok := stepRunFrom(ctx); ok {
			if id, found := n.runs.RunOfStepRun(ctx, tenantID, step); found {
				runID = id
			}
		}
	}
	now := n.now()
	items := make([]assetnoticequeue.Item, 0, len(assets))
	for _, a := range assets {
		if a == nil || !IsInternetFacing(a) {
			continue
		}
		// Never trust a mismatched tenant on the entity: the callback's tenant
		// comes from the authenticated sensor, and it alone decides where the
		// notice goes.
		if !a.TenantID().IsZero() && a.TenantID() != tenantID {
			continue
		}
		items = append(items, assetnoticequeue.Item{
			NoticeAsset: notification.NoticeAsset{
				AssetLink: notification.AssetLink{AssetID: a.ID(), BecameExposed: becameExposed, EdgeProvider: sharedEdge(a)},
				Name:      a.Name(), Type: string(a.Type()), Exposure: string(a.Exposure()),
			},
			RunID: runID, QueuedAt: now,
		})
	}
	if len(items) == 0 {
		return
	}
	// The assets are stored already: a canceled upload must not lose their
	// notice.
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sendTimeout)
	defer cancel()
	if err := n.queue.Queue(qctx, tenantID, items); err != nil {
		n.logger.Warn("failed to queue new-asset notice",
			"tenant_id", tenantID.String(), "count", len(items), "error", err)
	}
}

// Flush sends the notices that are due.
func (n *Notifier) Flush(ctx context.Context) {
	if n.queue == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	now := n.now()
	settled := now.Add(-n.settle)
	tenants, err := n.queue.DueTenants(ctx, now, settled)
	if err != nil {
		n.logger.Warn("failed to list due new-asset notices", "error", err)
		return
	}
	for _, tenantID := range tenants {
		err := n.queue.Take(ctx, tenantID, now, settled, now.Add(n.window),
			func(ctx context.Context, items []assetnoticequeue.Item) error {
				return n.send(ctx, tenantID, items)
			})
		if err != nil {
			n.logger.Warn("failed to send new-asset notice", "tenant_id", tenantID.String(), "error", err)
		}
	}
}

// send delivers the notices of items. An error keeps them queued, so it is
// returned only while nothing has been sent.
func (n *Notifier) send(ctx context.Context, tenantID shared.ID, items []assetnoticequeue.Item) error {
	if n.inApp != nil {
		p := inAppParams(tenantID, items, assetnotice.Compose(noticeAssets(items)))
		p.Audience = notification.AudienceAll
		if err := n.inApp.Notify(ctx, p); err != nil {
			return fmt.Errorf("in-app new-asset notice: %w", err)
		}
	}
	if n.outbox != nil {
		// A channel message is not narrowed per reader, and its routing is
		// decided by what it names: assets only some members may see go in a
		// message of their own.
		var open, restricted []assetnoticequeue.Item
		for _, it := range items {
			if it.Restricted {
				restricted = append(restricted, it)
			} else {
				open = append(open, it)
			}
		}
		for _, part := range [][]assetnoticequeue.Item{open, restricted} {
			n.enqueue(ctx, tenantID, part)
		}
	}
	n.tellOwners(ctx, tenantID, items)
	n.logger.Info("new internet-facing asset notice sent", "tenant_id", tenantID.String(), "count", len(items))
	return nil
}

func (n *Notifier) enqueue(ctx context.Context, tenantID shared.ID, items []assetnoticequeue.Item) {
	if len(items) == 0 {
		return
	}
	text := assetnotice.Compose(noticeAssets(items))
	params := outbox.EnqueueParams{
		TenantID:      tenantID,
		EventType:     string(integration.EventTypeNewAsset),
		AggregateType: "asset",
		Title:         text.Title,
		Body:          text.Body,
		// A new internet-facing asset is attack-surface growth, not a
		// finding: severity is a fixed label, and new_asset is exempt from
		// the per-integration severity filter (SeverityFilterApplies), so
		// the event-type switch alone decides delivery.
		Severity: "medium",
		URL:      linkTo(items),
		Metadata: metadata(items),
	}
	if len(items) == 1 {
		if id, err := uuid.Parse(items[0].AssetID.String()); err == nil {
			params.AggregateID = &id
		}
	}
	if err := n.outbox.Enqueue(ctx, params); err != nil {
		n.logger.Warn("failed to enqueue new-asset notification",
			"tenant_id", tenantID.String(), "count", len(items), "error", err)
	}
}

// tellOwners sends each person or team that owns some of the assets a notice
// about those, under their own notification preferences.
func (n *Notifier) tellOwners(ctx context.Context, tenantID shared.ID, items []assetnoticequeue.Item) {
	if n.inApp == nil {
		return
	}
	ids := make([]shared.ID, len(items))
	byID := make(map[shared.ID]assetnoticequeue.Item, len(items))
	for i, it := range items {
		ids[i] = it.AssetID
		byID[it.AssetID] = it
	}
	owners, err := n.queue.Owners(ctx, tenantID, ids)
	if err != nil {
		n.logger.Warn("failed to read owners of new assets", "tenant_id", tenantID.String(), "error", err)
		return
	}
	for _, o := range owners {
		owned := make([]assetnoticequeue.Item, 0, len(o.AssetIDs))
		for _, id := range o.AssetIDs {
			it, ok := byID[id]
			// A shared provider edge address is nobody's asset.
			if ok && it.EdgeProvider == "" {
				owned = append(owned, it)
			}
		}
		if len(owned) == 0 {
			continue
		}
		p := inAppParams(tenantID, owned, assetnotice.ComposeOwned(noticeAssets(owned)))
		audienceID := o.ID
		p.Audience, p.AudienceID = o.Audience, &audienceID
		if err := n.inApp.Notify(ctx, p); err != nil {
			n.logger.Warn("failed to notify asset owner", "tenant_id", tenantID.String(), "error", err)
		}
	}
}

// inAppParams is an in-app notice about items, without its audience.
func inAppParams(tenantID shared.ID, items []assetnoticequeue.Item, text assetnotice.Text) notification.NotificationParams {
	p := notification.NotificationParams{
		TenantID:         tenantID,
		NotificationType: notification.TypeAssetDiscovered,
		Severity:         notification.SeverityMedium,
		Title:            text.Title,
		Body:             text.Body,
		Message:          text.Message,
		ResourceType:     "asset",
		URL:              linkTo(items),
	}
	if len(items) == 1 {
		id := items[0].AssetID
		p.ResourceID = &id
		return p
	}
	p.Assets = make([]notification.AssetLink, len(items))
	for i, it := range items {
		p.Assets[i] = it.AssetLink
	}
	return p
}

// linkTo opens the assets themselves: one asset, or the inventory filtered to
// the internet-facing assets added when these were; existing assets that
// became exposed are listed by the changes view.
func linkTo(items []assetnoticequeue.Item) string {
	if len(items) == 1 {
		return AssetsPath + "/" + items[0].AssetID.String()
	}
	exposed := 0
	var since, until time.Time
	for _, it := range items {
		if it.BecameExposed {
			exposed++
		}
		seen := it.FirstSeen
		if seen.IsZero() {
			seen = it.QueuedAt
		}
		if since.IsZero() || seen.Before(since) {
			since = seen
		}
		if seen.After(until) {
			until = seen
		}
	}
	if exposed == 0 {
		return assetsURL(since, until)
	}
	return changesURL(len(items), exposed)
}

func noticeAssets(items []assetnoticequeue.Item) []notification.NoticeAsset {
	out := make([]notification.NoticeAsset, len(items))
	for i, it := range items {
		out[i] = it.NoticeAsset
	}
	return out
}

func metadata(items []assetnoticequeue.Item) map[string]any {
	listed := make([]map[string]any, 0, assetnotice.MaxListed)
	ids := make([]string, 0, len(items))
	exposed, review, sharedCount, edge := 0, 0, 0, ""
	run, oneRun := items[0].RunID, true
	for _, a := range items {
		ids = append(ids, a.AssetID.String())
		if a.BecameExposed {
			exposed++
		}
		if a.ToReview {
			review++
		}
		if a.EdgeProvider != "" {
			sharedCount++
			if edge == "" {
				edge = a.EdgeProvider
			}
		}
		oneRun = oneRun && a.RunID == run
		if len(listed) == assetnotice.MaxListed {
			continue
		}
		item := map[string]any{
			"id":             a.AssetID.String(),
			"name":           a.Name,
			"type":           a.Type,
			"exposure":       a.Exposure,
			"became_exposed": a.BecameExposed,
			"to_review":      a.ToReview,
		}
		if a.EdgeProvider != "" {
			item["edge_provider"] = a.EdgeProvider
		}
		listed = append(listed, item)
	}
	md := map[string]any{
		"asset_count":         len(items),
		"new_asset_count":     len(items) - exposed,
		"newly_exposed_count": exposed,
		"to_review_count":     review,
		"assets":              listed,
		"asset_ids":           ids,
		"internet_facing":     true,
		"truncated":           len(items) > len(listed),
	}
	if oneRun && !run.IsZero() {
		md["run_id"] = run.String()
	}
	if sharedCount > 0 {
		md["shared_count"] = sharedCount
		md["shared_provider"] = edge
	}
	return md
}
