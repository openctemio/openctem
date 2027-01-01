package integration

// Edge links against a real database (RFC-159): a stale full-row write never
// undoes a revoke or resurrects wiped keys, a spooled object needs the link to
// still hold the job, and the link limit holds under concurrent creates.

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func edgeRepoRig(t *testing.T) (*postgres.EdgeLinkRepository, shared.ID) {
	t.Helper()
	sqldb := setupTestDB(t)
	t.Cleanup(func() { _ = sqldb.Close() })
	tenant := shared.NewID()
	if _, err := sqldb.ExecContext(context.Background(), `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`,
		tenant.String(), "edge-"+tenant.String()); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	t.Cleanup(func() {
		_, _ = sqldb.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant.String())
	})
	return postgres.NewEdgeLinkRepository(&postgres.DB{DB: sqldb}), tenant
}

func newEdgeLink(tenant shared.ID, name string) *edgelink.Link {
	l := &edgelink.Link{ID: shared.NewID(), TenantID: tenant, Name: name, Mailbox: "bucket-a", Status: edgelink.StatusActive,
		SignSeedEnc: "sealed-sign", DecryptKeyEnc: "sealed-dec"}
	// Random like the service's: a prefix of the time-ordered id repeats within one millisecond.
	if _, err := rand.Read(l.LinkID[:]); err != nil {
		panic(err)
	}
	return l
}

func TestEdgeLinkRepo_StaleWriteCannotUndoARevoke(t *testing.T) {
	repo, tenant := edgeRepoRig(t)
	ctx := context.Background()
	l := newEdgeLink(tenant, "eu")
	if err := repo.Create(ctx, l); err != nil {
		t.Fatal(err)
	}
	slow, _ := repo.Get(ctx, tenant, l.ID) // the controller's copy, read before the console acts
	console, _ := repo.Get(ctx, tenant, l.ID)
	now := time.Now().UTC()
	console.WipeKeys()
	console.Status, console.RevokedAt, console.NextSyncAt = edgelink.StatusRevoked, &now, nil
	if err := repo.Update(ctx, console); err != nil {
		t.Fatal(err)
	}
	// The slow pass finishes minutes later and writes its whole copy.
	slow.SetError("relay_unavailable", now)
	if err := repo.Update(ctx, slow); !errors.Is(err, edgelink.ErrStale) {
		t.Fatalf("stale write: %v, want ErrStale", err)
	}
	got, _ := repo.Get(ctx, tenant, l.ID)
	if got.Status != edgelink.StatusRevoked || got.SignSeedEnc != "" || got.DecryptKeyEnc != "" || got.LastError != "" {
		t.Fatalf("revoke undone: %s keys %q/%q err %q", got.Status, got.SignSeedEnc, got.DecryptKeyEnc, got.LastError)
	}
	// Even a copy with the current version cannot revive an ended link.
	got.Status, got.SignSeedEnc = edgelink.StatusActive, "resurrected"
	if err := repo.Update(ctx, got); !errors.Is(err, edgelink.ErrStale) {
		t.Fatalf("write over an ended link: %v, want ErrStale", err)
	}
	// Another tenant's id is not found, not stale.
	other := *got
	other.TenantID = shared.NewID()
	if err := repo.Update(ctx, &other); !errors.Is(err, edgelink.ErrNotFound) {
		t.Fatalf("cross-tenant update: %v, want ErrNotFound", err)
	}
}

func TestEdgeLinkRepo_ListDueIsPartialAndPutObjectNeedsTheOpenJob(t *testing.T) {
	repo, tenant := edgeRepoRig(t)
	ctx := context.Background()
	l := newEdgeLink(tenant, "eu")
	if err := repo.Create(ctx, l); err != nil {
		t.Fatal(err)
	}
	cur, _ := repo.Get(ctx, tenant, l.ID)
	cmd := shared.NewID()
	cur.OpenCommandID = &cmd
	cur.PendingScope, cur.PendingScopeName = []byte("a-large-sealed-scope"), "scope-1"
	if err := repo.Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	due, err := repo.ListDue(ctx, time.Now().Add(time.Hour), 1000)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range due {
		if d.ID.Equals(l.ID) {
			found = true
			if len(d.PendingScope) != 0 || d.SignSeedEnc != "" {
				t.Fatal("ListDue loaded the sealed scope or keys")
			}
		}
	}
	if !found {
		t.Fatal("the link with an open job is not due")
	}
	obj := edgelink.Object{Kind: edgelink.ObjectPage, Seq: 1, Data: []byte("sealed")}
	if err := repo.PutObject(ctx, tenant, l.ID, cmd, obj, 10); err != nil {
		t.Fatal(err)
	}
	if err := repo.PutObject(ctx, tenant, l.ID, cmd, obj, 10); !errors.Is(err, edgelink.ErrObjectExists) {
		t.Fatalf("second put: %v, want ErrObjectExists", err)
	}
	// The console revokes: the link lets go of the job; late uploads are refused.
	cur, _ = repo.Get(ctx, tenant, l.ID)
	cur.OpenCommandID = nil
	if err := repo.Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	obj.Seq = 2
	if err := repo.PutObject(ctx, tenant, l.ID, cmd, obj, 10); !errors.Is(err, edgelink.ErrJobClosed) {
		t.Fatalf("put after the link let go: %v, want ErrJobClosed", err)
	}
}

func TestEdgeLinkRepo_CreateLimitedHoldsUnderConcurrency(t *testing.T) {
	repo, tenant := edgeRepoRig(t)
	ctx := context.Background()
	const tries = 12
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		ok, lim int
	)
	start := make(chan struct{})
	for i := 0; i < tries; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			l := newEdgeLink(tenant, "link-"+shared.NewID().String())
			err := repo.CreateLimited(ctx, l, edgelink.MaxLinksPerTenant, 100, time.Now().Add(-time.Hour))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, edgelink.ErrLimit):
				lim++
			default:
				t.Errorf("create: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if n, _ := repo.CountLive(ctx, tenant); ok != edgelink.MaxLinksPerTenant || n != edgelink.MaxLinksPerTenant || lim != tries-ok {
		t.Fatalf("created %d (live %d), refused %d of %d; want exactly %d created", ok, n, lim, tries, edgelink.MaxLinksPerTenant)
	}
}

// The transport is kept, and wrong checks are counted by the database write:
// of many parallel writes from one read, one is counted.
func TestEdgeLinkRepo_TransportAndWrongTries(t *testing.T) {
	repo, tenant := edgeRepoRig(t)
	ctx := context.Background()
	old := newEdgeLink(tenant, "before")
	if err := repo.Create(ctx, old); err != nil {
		t.Fatal(err)
	}
	l := newEdgeLink(tenant, "eu")
	l.Status, l.Transport = edgelink.StatusAwaitingApproval, edgelink.TransportTunnel
	if err := repo.Create(ctx, l); err != nil {
		t.Fatal(err)
	}
	if got, err := repo.Get(ctx, tenant, old.ID); err != nil || got.Transport != "" || got.ApproveFailures != 0 {
		t.Fatalf("a link without a transport: %v %+v", err, got)
	}

	const parallel = 16
	copies := make([]*edgelink.Link, parallel)
	for i := range copies {
		c, err := repo.Get(ctx, tenant, l.ID)
		if err != nil {
			t.Fatal(err)
		}
		c.ApproveFailures++
		copies[i] = c
	}
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		written int
	)
	for _, c := range copies {
		wg.Go(func() {
			err := repo.Update(ctx, c)
			switch {
			case err == nil:
				mu.Lock()
				written++
				mu.Unlock()
			case !errors.Is(err, edgelink.ErrStale):
				t.Error(err)
			}
		})
	}
	wg.Wait()
	got, err := repo.Get(ctx, tenant, l.ID)
	if err != nil {
		t.Fatal(err)
	}
	if written != 1 || got.ApproveFailures != 1 || got.Transport != edgelink.TransportTunnel {
		t.Fatalf("%d writes, %d counted, transport %q", written, got.ApproveFailures, got.Transport)
	}
}
