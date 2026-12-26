package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type adminInbox struct {
	messages []string
	err      error
}

func (a *adminInbox) DeliverAdmins(_ context.Context, subject, body string) error {
	if a.err != nil {
		return a.err
	}
	a.messages = append(a.messages, subject+"\n"+body)
	return nil
}

type adminChainMock struct {
	breaks []admin.AuditChainBreak
	err    error
}

func (a *adminChainMock) VerifyChain(context.Context) (*admin.AuditChainReport, error) {
	if a.err != nil {
		return nil, a.err
	}
	return &admin.AuditChainReport{Breaks: a.breaks}, nil
}

// chainBench runs the hourly verification against chains the test breaks.
type chainBench struct {
	t       *testing.T
	v       *chainVerifierMock
	tenants *tenantListerMock
	admins  *adminChainMock
	inbox   *adminInbox
	repo    *consolesettingtest.Repo
	c       *AuditChainVerifyController
}

func newChainBench(t *testing.T, tenants int) *chainBench {
	b := &chainBench{t: t, v: &chainVerifierMock{results: map[string]*audit.ChainVerifyResult{}, errs: map[string]error{}},
		tenants: &tenantListerMock{ids: mkTenantIDs(tenants)}, admins: &adminChainMock{}, inbox: &adminInbox{}, repo: consolesettingtest.NewRepo()}
	b.restart()
	return b
}

func (b *chainBench) restart() {
	b.c = newTellingController(b.v, b.tenants, b.admins, b.inbox, b.repo)
}

func (b *chainBench) breakChain(id shared.ID, positions ...int64) {
	r := &audit.ChainVerifyResult{TenantID: id.String(), OK: len(positions) == 0}
	for _, p := range positions {
		r.Breaks = append(r.Breaks, audit.ChainBreak{AuditLogID: fmt.Sprintf("log-%d", p), ChainPosition: p, Reason: "hash_mismatch"})
	}
	b.v.results[id.String()] = r
}

func (b *chainBench) run(want int, why string) {
	b.t.Helper()
	if _, err := b.c.Reconcile(context.Background()); err != nil {
		b.t.Fatal(err)
	}
	if len(b.inbox.messages) != want {
		b.t.Fatalf("%s: want %d messages, got %d: %q", why, want, len(b.inbox.messages), b.inbox.messages)
	}
}

func TestAuditChainBreakReachesTheAdministrators(t *testing.T) {
	b := newChainBench(t, 2)
	b.run(0, "clean chains")
	org := b.tenants.ids[1]
	b.breakChain(org, 7, 8)
	b.run(1, "a broken chain")
	m := b.inbox.messages[0]
	if !strings.Contains(m, "CRITICAL") || !strings.Contains(m, "one organization") || !strings.Contains(m, "2 entries") {
		t.Fatalf("message = %q", m)
	}
	// A chat room may have guests: no organization and no row in it.
	if strings.Contains(m, org.String()) || strings.Contains(m, "log-7") {
		t.Fatalf("the message names the organization or a row: %q", m)
	}
	b.run(1, "the same break")
	b.restart()
	b.run(1, "the same break after a restart")
	b.breakChain(org, 7, 8, 11)
	b.run(2, "one more break")
}

func TestAuditChainSystemAndAdministratorLogsAreTold(t *testing.T) {
	b := newChainBench(t, 0)
	b.breakChain(auditdom.SystemChainTenantID, 3)
	b.run(1, "the sign-in log")
	b.admins.breaks = []admin.AuditChainBreak{{Position: 4, ID: "a-4", Reason: admin.ChainBreakChanged}}
	b.run(2, "the administrators' own log")
	if m := b.inbox.messages[1]; !strings.Contains(m, "administrators") {
		t.Fatalf("message = %q", m)
	}
	b.admins.err = errors.New("timeout")
	b.run(2, "it could not be verified this time")
	b.admins.err = nil
	b.run(2, "still the known break")
}

// An installation that existed before may get this as its first message, for
// breaks an old version left: the text says so, and where to look.
func TestAuditChainMessageSaysWhereToLook(t *testing.T) {
	const old, page = "come from an old version of the platform", "tab Audit chain"
	org := chainMessage(map[string]int{mkTenantIDs(1)[0].String(): 2})
	if !strings.Contains(org, old) || !strings.Contains(org, page) {
		t.Fatalf("organization: %s", org)
	}
	if own := chainMessage(map[string]int{adminChainID: 1}); !strings.Contains(own, old) || strings.Contains(own, page) {
		t.Fatalf("administrators' log has no such page: %s", own)
	}
}

func TestAuditChainMessageIsTriedAgain(t *testing.T) {
	b := newChainBench(t, 1)
	b.breakChain(b.tenants.ids[0], 7)
	b.inbox.err = errors.New("mail server refused")
	b.run(0, "nothing accepted it")
	b.inbox.err = nil
	b.run(1, "the next run sends it")
	b.run(1, "once")
}

// A chain that cannot be verified for one run keeps its known breaks.
func TestAuditChainFailedWalkForgetsNothing(t *testing.T) {
	b := newChainBench(t, 2)
	org := b.tenants.ids[0]
	b.breakChain(org, 7)
	b.run(1, "first sight")
	b.v.errs[org.String()] = errors.New("timeout")
	b.run(1, "not verified")
	delete(b.v.errs, org.String())
	b.run(1, "still the known break")
}

// A run that ends early tells what it found so far.
func TestAuditChainPartialRunStillTells(t *testing.T) {
	b := newChainBench(t, 3)
	b.breakChain(auditdom.SystemChainTenantID, 3)
	ctx, cancel := context.WithCancel(context.Background())
	b.c.audit = cancelAfter{b.v, cancel}
	if _, err := b.c.Reconcile(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if len(b.inbox.messages) != 1 {
		t.Fatalf("messages = %q", b.inbox.messages)
	}
	b.c.audit = b.v
	b.run(1, "the complete run repeats nothing")
}

type cancelAfter struct {
	chainVerifier
	cancel context.CancelFunc
}

func (c cancelAfter) VerifyChain(ctx context.Context, id shared.ID, limit int) (*audit.ChainVerifyResult, error) {
	defer c.cancel()
	return c.chainVerifier.VerifyChain(ctx, id, limit)
}

// Thousands of broken rows fit the memory (one setting holds 8 KB), are told
// once, and a growing number is told again.
func TestAuditChainManyBreaks(t *testing.T) {
	b := newChainBench(t, 1)
	many := make([]int64, 5000)
	for i := range many {
		many[i] = int64(i + 1)
	}
	b.breakChain(b.tenants.ids[0], many...)
	b.run(1, "first sight")
	for key, row := range b.repo.Rows {
		if len(row.Value) > 7000 {
			t.Fatalf("%s holds %d bytes, the database allows 8192", key, len(row.Value))
		}
	}
	b.restart()
	b.run(1, "the same breaks after a restart")
	b.breakChain(b.tenants.ids[0], append(many, 9999)...)
	b.run(2, "one more")
	b.v.errs[b.tenants.ids[0].String()] = errors.New("timeout")
	b.run(2, "not verified")
	delete(b.v.errs, b.tenants.ids[0].String())
	b.run(2, "verified again, nothing new")
	b.breakChain(b.tenants.ids[0], many[:400]...)
	b.run(2, "most were repaired")
	b.breakChain(b.tenants.ids[0], many[:401]...)
	b.run(3, "a new one after the repair")
}

// One replica verifies and tells.
func TestAuditChainVerifyIsExclusive(t *testing.T) {
	var c any = newChainBench(t, 0).c
	if ex, ok := c.(Exclusive); !ok || !ex.Exclusive() {
		t.Fatal("every replica would send the same message")
	}
}
