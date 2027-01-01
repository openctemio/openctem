package assetdiscovery

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetnoticequeue"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/notification/assetnotice"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeOutbox struct {
	mu    sync.Mutex
	items []outbox.EnqueueParams
}

func (f *fakeOutbox) Enqueue(_ context.Context, p outbox.EnqueueParams) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.items = append(f.items, p)
	return nil
}

type fakeInApp struct {
	mu    sync.Mutex
	err   error
	items []notification.NotificationParams
}

func (f *fakeInApp) Notify(_ context.Context, p notification.NotificationParams) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.items = append(f.items, p)
	return nil
}

// fakeQueue is the queue in memory, with the store's rules.
type fakeQueue struct {
	pending map[shared.ID][]assetnoticequeue.Item
	closes  map[shared.ID]time.Time
	owners  []assetnoticequeue.Owner
}

func newFakeQueue() *fakeQueue {
	return &fakeQueue{pending: map[shared.ID][]assetnoticequeue.Item{}, closes: map[shared.ID]time.Time{}}
}

func (q *fakeQueue) Queue(_ context.Context, tenantID shared.ID, items []assetnoticequeue.Item) error {
next:
	for _, it := range items {
		for _, have := range q.pending[tenantID] {
			if have.AssetID == it.AssetID {
				continue next
			}
		}
		q.pending[tenantID] = append(q.pending[tenantID], it)
	}
	return nil
}

func (q *fakeQueue) DueTenants(_ context.Context, now, settled time.Time) ([]shared.ID, error) {
	var out []shared.ID
	for tenant, items := range q.pending {
		if !q.closes[tenant].After(now) && len(items) > 0 && !items[0].QueuedAt.After(settled) {
			out = append(out, tenant)
		}
	}
	return out, nil
}

func (q *fakeQueue) Take(ctx context.Context, tenantID shared.ID, _, settled, closes time.Time,
	send func(context.Context, []assetnoticequeue.Item) error,
) error {
	var take, keep []assetnoticequeue.Item
	for _, it := range q.pending[tenantID] {
		if it.QueuedAt.After(settled) {
			keep = append(keep, it)
		} else {
			take = append(take, it)
		}
	}
	if err := send(ctx, take); err != nil {
		return err
	}
	q.pending[tenantID], q.closes[tenantID] = keep, closes
	return nil
}

func (q *fakeQueue) Owners(context.Context, shared.ID, []shared.ID) ([]assetnoticequeue.Owner, error) {
	return q.owners, nil
}

// manualClock is the notifier's clock: it moves when the test says.
type manualClock struct {
	t time.Time
	n *Notifier
}

// settle lets the settle delay pass and sweeps.
func (c *manualClock) settle() {
	c.t = c.t.Add(defaultSettle)
	c.n.Flush(context.Background())
}

// fire lets the window pass and sweeps.
func (c *manualClock) fire() {
	c.t = c.t.Add(c.n.window)
	c.n.Flush(context.Background())
}

func newTestNotifier() (*Notifier, *fakeOutbox, *fakeInApp, *manualClock) {
	o, in := &fakeOutbox{}, &fakeInApp{}
	n := NewNotifier(newFakeQueue(), o, in, time.Minute, logger.NewNop())
	clk := &manualClock{t: time.Date(2026, 11, 5, 8, 0, 0, 0, time.UTC), n: n}
	n.now = func() time.Time { return clk.t }
	return n, o, in, clk
}

func publicAsset(t *testing.T, tenant shared.ID, name string) *asset.Asset {
	t.Helper()
	a, err := asset.NewAssetWithTenant(tenant, name, asset.AssetTypeDomain, asset.CriticalityMedium)
	if err != nil {
		t.Fatal(err)
	}
	a.SetExposure(asset.ExposurePublic)
	return a
}

func internalAsset(t *testing.T, tenant shared.ID, name string) *asset.Asset {
	t.Helper()
	a, err := asset.NewAssetWithTenant(tenant, name, asset.AssetTypeHost, asset.CriticalityMedium)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// The first discovery of an idle tenant waits only the settle delay.
func TestNotifier_FirstDiscoveryNotifiesAfterTheSettleDelay(t *testing.T) {
	n, o, in, clk := newTestNotifier()
	tenant := shared.NewID()
	a := publicAsset(t, tenant, "api.example.com")

	n.AssetsDiscovered(context.Background(), tenant, []*asset.Asset{a})
	if len(o.items)+len(in.items) != 0 {
		t.Fatal("announced before the ingest could attribute the asset")
	}
	clk.settle()

	if len(o.items) != 1 || len(in.items) != 1 {
		t.Fatalf("outbox=%d inapp=%d, want 1/1", len(o.items), len(in.items))
	}
	ob := o.items[0]
	if ob.TenantID != tenant || ob.EventType != string(integration.EventTypeNewAsset) {
		t.Fatalf("outbox params %+v", ob)
	}
	if ob.AggregateID == nil || ob.AggregateID.String() != a.ID().String() {
		t.Fatal("single-asset notification should reference the asset")
	}
	ia := in.items[0]
	if ia.TenantID != tenant || ia.NotificationType != notification.TypeAssetDiscovered || ia.Audience != notification.AudienceAll {
		t.Fatalf("in-app params %+v", ia)
	}
	if !strings.Contains(ia.Title, "api.example.com") {
		t.Fatalf("title %q does not name the asset", ia.Title)
	}
}

func TestNotifier_InternalAssetsNeverNotify(t *testing.T) {
	n, o, in, clk := newTestNotifier()
	tenant := shared.NewID()
	n.AssetsDiscovered(context.Background(), tenant, []*asset.Asset{internalAsset(t, tenant, "10.0.0.7")})
	clk.fire()
	if len(o.items)+len(in.items) != 0 {
		t.Fatalf("internal asset produced %d notifications", len(o.items)+len(in.items))
	}
}

// A large recon run arrives as many batches: one immediate notice, then ONE
// summary per window, never one per asset.
func TestNotifier_LargeRunIsCoalescedPerWindow(t *testing.T) {
	n, o, in, clk := newTestNotifier()
	tenant := shared.NewID()

	n.AssetsDiscovered(context.Background(), tenant, []*asset.Asset{publicAsset(t, tenant, "first.example.com")})
	clk.settle()
	for batch := 0; batch < 50; batch++ {
		assets := make([]*asset.Asset, 0, 40)
		for i := 0; i < 40; i++ {
			assets = append(assets, publicAsset(t, tenant, fmt.Sprintf("b%d-%d.example.com", batch, i)))
		}
		n.AssetsDiscovered(context.Background(), tenant, assets)
	}
	if len(o.items) != 1 || len(in.items) != 1 {
		t.Fatalf("during the window: outbox=%d inapp=%d, want only the leading notice", len(o.items), len(in.items))
	}

	clk.fire() // window closes: one summary for the 2000 buffered assets
	if len(o.items) != 2 || len(in.items) != 2 {
		t.Fatalf("after window: outbox=%d inapp=%d, want 2/2", len(o.items), len(in.items))
	}
	summary := o.items[1]
	if summary.Metadata["asset_count"] != 2000 {
		t.Fatalf("summary asset_count = %v, want 2000", summary.Metadata["asset_count"])
	}
	if listed := summary.Metadata["assets"].([]map[string]any); len(listed) != assetnotice.MaxListed {
		t.Fatalf("summary lists %d assets, want cap %d", len(listed), assetnotice.MaxListed)
	}
	if len(summary.Metadata["asset_ids"].([]string)) != 2000 || len(in.items[1].Assets) != 2000 {
		t.Fatal("every asset of the summary must be named by id")
	}
	if summary.AggregateID != nil {
		t.Fatal("multi-asset summary must not point at a single asset")
	}
	if !strings.HasPrefix(in.items[1].Title, "2,000 new internet-facing assets") {
		t.Fatalf("summary title %q", in.items[1].Title)
	}

	// Quiet window: no notification...
	clk.fire()
	if len(o.items) != 2 {
		t.Fatalf("empty window sent a notification")
	}
	// ...and the next discovery only waits the settle delay again.
	clk.fire()
	n.AssetsDiscovered(context.Background(), tenant, []*asset.Asset{publicAsset(t, tenant, "later.example.com")})
	clk.settle()
	if len(o.items) != 3 {
		t.Fatalf("idle tenant not notified (outbox=%d)", len(o.items))
	}
}

func TestNotifier_DedupWithinWindow(t *testing.T) {
	n, o, _, clk := newTestNotifier()
	tenant := shared.NewID()
	n.AssetsDiscovered(context.Background(), tenant, []*asset.Asset{publicAsset(t, tenant, "lead.example.com")})
	clk.settle()

	dup := publicAsset(t, tenant, "dup.example.com")
	n.AssetsDiscovered(context.Background(), tenant, []*asset.Asset{dup, dup})
	n.AssetsDiscovered(context.Background(), tenant, []*asset.Asset{dup})
	clk.fire()

	if len(o.items) != 2 {
		t.Fatalf("outbox=%d, want 2", len(o.items))
	}
	if got := o.items[1].Metadata["asset_count"]; got != 1 {
		t.Fatalf("duplicate asset counted %v times, want 1", got)
	}
}

func TestNotifier_TenantIsolation(t *testing.T) {
	n, o, in, clk := newTestNotifier()
	t1, t2 := shared.NewID(), shared.NewID()

	n.AssetsDiscovered(context.Background(), t1, []*asset.Asset{publicAsset(t, t1, "one.example.com")})
	clk.settle()
	// Tenant 2 is idle: its own window, not merged into t1's.
	n.AssetsDiscovered(context.Background(), t2, []*asset.Asset{publicAsset(t, t2, "two.example.com")})
	clk.settle()
	// A tenant-1 asset delivered under tenant 2's callback is dropped.
	n.AssetsDiscovered(context.Background(), t2, []*asset.Asset{publicAsset(t, t1, "leak.example.com")})
	clk.fire()

	if len(o.items) != 2 || len(in.items) != 2 {
		t.Fatalf("outbox=%d inapp=%d, want 2/2", len(o.items), len(in.items))
	}
	for _, it := range o.items {
		body := it.Title + it.Body
		if it.TenantID == t2 && strings.Contains(body, "one.example.com") {
			t.Fatal("tenant 1 asset leaked into tenant 2 notification")
		}
		if strings.Contains(body, "leak.example.com") {
			t.Fatal("cross-tenant asset was notified")
		}
	}
	if o.items[0].TenantID != t1 || o.items[1].TenantID != t2 {
		t.Fatalf("tenants = %s,%s", o.items[0].TenantID, o.items[1].TenantID)
	}
}

// What is queued when a copy stops is sent by whichever copy sweeps next.
func TestNotifier_RestartLosesNothing(t *testing.T) {
	n, o, _, clk := newTestNotifier()
	tenant := shared.NewID()
	n.AssetsDiscovered(context.Background(), tenant, []*asset.Asset{publicAsset(t, tenant, "buffered.example.com")})
	n.Start(context.Background())
	n.Stop()
	if len(o.items) != 0 {
		t.Fatalf("stop sent %d notices", len(o.items))
	}

	next := NewNotifier(n.queue, o, nil, time.Minute, logger.NewNop())
	next.now = n.now
	clk.n = next
	clk.settle()
	if len(o.items) != 1 || !strings.Contains(o.items[0].Title, "buffered.example.com") {
		t.Fatalf("the queued asset was not announced (outbox=%d)", len(o.items))
	}
}

// A failed in-app notice keeps the assets queued.
func TestNotifier_FailedNoticeIsSentAgain(t *testing.T) {
	n, o, in, clk := newTestNotifier()
	tenant := shared.NewID()
	in.err = errors.New("database down")
	n.AssetsDiscovered(context.Background(), tenant, []*asset.Asset{publicAsset(t, tenant, "a.example.com")})
	clk.settle()
	if len(o.items) != 0 {
		t.Fatal("channels told while the notice failed")
	}
	in.err = nil
	clk.settle()
	if len(in.items) != 1 || len(o.items) != 1 {
		t.Fatalf("inapp=%d outbox=%d after the retry, want 1/1", len(in.items), len(o.items))
	}
}

// Owners of the assets get a notice about their own.
func TestNotifier_OwnersAreToldAboutTheirAssets(t *testing.T) {
	n, _, in, clk := newTestNotifier()
	tenant, person := shared.NewID(), shared.NewID()
	mine := publicAsset(t, tenant, "mine.example.com")
	n.queue.(*fakeQueue).owners = []assetnoticequeue.Owner{
		{Audience: notification.AudienceUser, ID: person, AssetIDs: []shared.ID{mine.ID()}},
	}
	n.AssetsDiscovered(context.Background(), tenant, []*asset.Asset{mine, publicAsset(t, tenant, "other.example.com")})
	clk.settle()

	if len(in.items) != 2 {
		t.Fatalf("inapp=%d, want the organization's and the owner's", len(in.items))
	}
	own := in.items[1]
	if own.Audience != notification.AudienceUser || own.AudienceID == nil || *own.AudienceID != person ||
		own.ResourceID == nil || *own.ResourceID != mine.ID() || strings.Contains(own.Title+own.Body, "other.example.com") {
		t.Fatalf("owner notice = %+v", own)
	}
}

func TestNotifier_ExistingAssetBecameExposed(t *testing.T) {
	n, o, in, clk := newTestNotifier()
	tenant := shared.NewID()
	host := internalAsset(t, tenant, "10.9.9.9")
	host.SetInternetAccessible(true)

	n.AssetsExposed(context.Background(), tenant, []*asset.Asset{host})
	clk.settle()
	if len(in.items) != 1 || !strings.HasPrefix(in.items[0].Title, "Asset now internet-facing: 10.9.9.9") {
		t.Fatalf("in-app = %+v", in.items)
	}

	// Mixed window: one new + one newly exposed -> one combined summary.
	n.AssetsDiscovered(context.Background(), tenant, []*asset.Asset{publicAsset(t, tenant, "new.example.com")})
	other := internalAsset(t, tenant, "10.9.9.10")
	other.SetExposure(asset.ExposurePublic)
	n.AssetsExposed(context.Background(), tenant, []*asset.Asset{other})
	clk.fire()
	if len(o.items) != 2 {
		t.Fatalf("outbox = %d, want 2", len(o.items))
	}
	sum := o.items[1]
	if sum.Title != "2 assets newly exposed to the internet" || sum.Metadata["newly_exposed_count"] != 1 || sum.Metadata["new_asset_count"] != 1 {
		t.Fatalf("mixed summary = %q %v", sum.Title, sum.Metadata)
	}
	if sum.URL != ChangesURL {
		t.Fatalf("mixed summary URL = %q", sum.URL)
	}
	// One asset links to the asset itself.
	if o.items[0].URL != "/assets/"+host.ID().String() {
		t.Fatalf("exposed-only URL = %q", o.items[0].URL)
	}
}

func TestNotifier_NilSinksAreSafe(t *testing.T) {
	tenant := shared.NewID()
	for _, queue := range []assetnoticequeue.Store{nil, newFakeQueue()} {
		n := NewNotifier(queue, nil, nil, 0, nil)
		n.SetSettle(0)
		n.AssetsDiscovered(context.Background(), tenant, []*asset.Asset{publicAsset(t, tenant, "x.example.com")})
		n.Flush(context.Background())
		n.Stop()
	}
}
