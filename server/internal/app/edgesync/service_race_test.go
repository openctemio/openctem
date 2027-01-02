package edgesync

// Review fixes: a slow pass never undoes a console action, a revoke lets go
// of the open job, an unanswered approval expires, an emptied scope stops the
// edge, and the install command keeps the pairing code off the command line.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/contract/syncfeed"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// hookLinks runs a function right after the first Get, standing for a
// console action on another replica while a controller pass is working.
type hookLinks struct {
	*memLinks
	after func()
}

func (h *hookLinks) Get(ctx context.Context, tenantID, id shared.ID) (*edgelink.Link, error) {
	l, err := h.memLinks.Get(ctx, tenantID, id)
	if f := h.after; f != nil {
		h.after = nil
		f()
	}
	return l, err
}

func TestScheduledSync_RevokeMeanwhileIsNotUndone(t *testing.T) {
	r := newRig(t)
	l, _ := r.activeLink()
	hook := &hookLinks{memLinks: r.links}
	r.svc.links = hook
	due := r.link(l.ID.String())
	due.NextSyncAt = nil
	if err := r.links.Update(context.Background(), due); err != nil {
		t.Fatal(err)
	}
	hook.after = func() {
		if _, err := r.svc.Revoke(context.Background(), r.tenant, l.ID, auditapp.AuditContext{}); err != nil {
			t.Error(err)
		}
	}
	queued, err := r.svc.ScheduledSync(context.Background(), due)
	if err != nil || queued {
		t.Fatalf("the stale pass queued=%v err=%v; it must stop quietly", queued, err)
	}
	got := r.link(l.ID.String())
	if got.Status != edgelink.StatusRevoking || len(got.PendingScope) == 0 || got.SignSeedEnc == "" {
		t.Fatalf("the revoke was overwritten: status %s, revoked scope %d bytes", got.Status, len(got.PendingScope))
	}
	if got.OpenCommandID != nil {
		t.Fatal("the stale pass left a job on the revoking link")
	}
	for _, c := range r.commands {
		if c.Status == command.CommandStatusPending {
			t.Fatal("the stale pass left a pending relay job behind")
		}
	}
}

func TestScheduledSync_WipedLinkNeverGetsItsKeysBack(t *testing.T) {
	r := newRig(t)
	res, l := r.create()
	e := newEdge(t, res.PairingCode, l.OfferObject)
	cmd := r.sync(l)
	l = r.finish(l, cmd, []string{"created"}, edgelink.Object{Kind: edgelink.ObjectHello, Seq: 1, Data: e.hello()})
	if l.Status != edgelink.StatusAwaitingApproval {
		t.Fatalf("status %s", l.Status)
	}
	stale := r.link(l.ID.String()) // a controller copy read before the revoke
	if _, err := r.svc.Revoke(context.Background(), r.tenant, l.ID, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	stale.SetError("x", time.Now())
	if err := r.links.Update(context.Background(), stale); !errors.Is(err, edgelink.ErrStale) {
		t.Fatalf("a stale write over a wiped link: %v, want ErrStale", err)
	}
	got := r.link(l.ID.String())
	if got.Status != edgelink.StatusRevoked || got.SignSeedEnc != "" || got.DecryptKeyEnc != "" {
		t.Fatalf("wiped link came back: %s keys %q", got.Status, got.SignSeedEnc)
	}
}

func TestRevoke_LetsGoOfTheOpenJob(t *testing.T) {
	r := newRig(t)
	l, _ := r.activeLink()
	cmd := r.sync(l)
	if cmd == nil {
		t.Fatal("no job")
	}
	cmd.Status = command.CommandStatusRunning
	if _, err := r.svc.Revoke(context.Background(), r.tenant, l.ID, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	got := r.link(l.ID.String())
	if got.OpenCommandID != nil {
		t.Fatal("the revoked link still holds the open job")
	}
	if cmd.Status != command.CommandStatusCanceled {
		t.Fatalf("the relay job is %s, want canceled", cmd.Status)
	}
	// The relay's late upload finds no open job.
	err := r.upload(r.relay, cmd.ID.String(), edgelink.ObjectPage, 1, []byte("x"))
	if !errors.Is(err, ErrNotOpen) {
		t.Fatalf("late upload: %v, want ErrNotOpen", err)
	}
}

func TestApproval_ExpiresAfterTheTTL(t *testing.T) {
	r := newRig(t)
	res, l := r.create()
	e := newEdge(t, res.PairingCode, l.OfferObject)
	cmd := r.sync(l)
	l = r.finish(l, cmd, []string{"created"}, edgelink.Object{Kind: edgelink.ObjectHello, Seq: 1, Data: e.hello()})
	if l.Status != edgelink.StatusAwaitingApproval {
		t.Fatalf("status %s", l.Status)
	}
	r.svc.now = func() time.Time { return time.Now().Add(ApprovalTTL + time.Minute) }
	if _, err := r.svc.Approve(context.Background(), r.tenant, l.ID, e.check(), nil, auditapp.AuditContext{}); !errors.Is(err, edgelink.ErrState) {
		t.Fatalf("approve after the TTL: %v, want ErrState", err)
	}
	if _, err := r.svc.ScheduledSync(context.Background(), r.link(l.ID.String())); err != nil {
		t.Fatal(err)
	}
	got := r.link(l.ID.String())
	if got.Status != edgelink.StatusFailed || got.SignSeedEnc != "" || got.LastError != ErrClassApprovalExpired {
		t.Fatalf("after the TTL: %s %q keys %q", got.Status, got.LastError, got.SignSeedEnc)
	}
}

func TestScope_EmptiedScopeStopsTheEdge(t *testing.T) {
	r := newRig(t)
	l, e := r.activeLink()
	cmd := r.sync(l)
	l = r.finish(l, cmd, []string{"created"})
	if l.ScopeSeq == 0 || len(l.PendingScope) != 0 {
		t.Fatalf("scope #1 not delivered: seq %d pending %d", l.ScopeSeq, len(l.PendingScope))
	}
	// The tenant removes its last public scope entry.
	r.scope.verified, r.scope.targets = nil, nil
	cmd = r.sync(l)
	if cmd == nil {
		t.Fatal("no job after the scope emptied")
	}
	l = r.link(l.ID.String())
	if len(l.PendingScope) == 0 {
		t.Fatal("nothing sealed: the edge would keep scanning the removed roots")
	}
	peer, err := syncfeed.NewPeer(e.offer.SignKey)
	if err != nil {
		t.Fatal(err)
	}
	op, err := syncfeed.Open([]*syncfeed.DecryptionKey{e.dec}, peer,
		syncfeed.Address{Kind: syncfeed.KindScope, Link: e.offer.Link, Seq: l.ScopeSeq}, l.PendingScope)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := syncfeed.DecodeScope(op.Body, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if doc.Revoked || len(doc.Active) != 0 || doc.InScope("example.com") || doc.InScope("www.example.com") {
		t.Fatalf("the idle document lets the edge work: %+v", doc)
	}
	if l.LastError != ErrClassScopeEmpty {
		t.Fatalf("last error %q, want %q", l.LastError, ErrClassScopeEmpty)
	}
}

func TestScope_EmptyErrorTextIsTheContractsOwn(t *testing.T) {
	s := syncfeed.Scope{Rev: syncfeed.ReaderRev}
	if err := s.Validate(time.Now()); !scopeIsEmpty(err) {
		t.Fatalf("the contract's empty-scope error changed: %v", err)
	}
}

func TestInstallCommand_PinnedImageAndNoCodeOnTheCommandLine(t *testing.T) {
	r := newRig(t)
	res, _ := r.create()
	cmd := res.InstallCommand
	if strings.Contains(cmd, ":latest") || !strings.Contains(cmd, "ghcr.io/openctemio/sensor:v") {
		t.Fatalf("the image is not the pinned release: %s", cmd)
	}
	// Every command is before the here-document; the code is only inside it, fed to docker on
	// its standard input.
	commands, input, ok := strings.Cut(cmd, "<<'EOF'\n")
	if !ok || strings.Contains(commands, res.PairingCode) || strings.Contains(commands, "PAIR_CODE") ||
		!strings.Contains(commands, "--env-file /dev/stdin") || !strings.Contains(input, "SENSOR_EDGE_PAIR_CODE="+res.PairingCode) ||
		!strings.HasSuffix(strings.TrimRight(input, "\n"), "\nEOF") || strings.Count(cmd, res.PairingCode) != 1 {
		t.Fatalf("the pairing code is on the command line: %s", cmd)
	}
}

func TestCreate_NeedsAPinnedImage(t *testing.T) {
	r := newRig(t)
	r.svc.image = func() string { return "" }
	_, err := r.svc.Create(context.Background(), CreateInput{TenantID: r.tenant, Name: "x", Mailbox: "b",
		RelaySensorID: r.relay.ID.String()}, auditapp.AuditContext{})
	if !errors.Is(err, ErrNoRelease) {
		t.Fatalf("create without a pinned image: %v", err)
	}
}
