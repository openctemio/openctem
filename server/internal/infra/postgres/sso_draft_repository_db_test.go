package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
)

func (f *connectionFixture) drafts() *SSODraftRepository {
	return NewSSODraftRepository(&DB{DB: f.db})
}

// draft is a stored Microsoft or Google draft of the fixture's organization.
func (f *connectionFixture) draft(t *testing.T, provider identityprovider.Provider) *ssodraft.Draft {
	t.Helper()
	d := &ssodraft.Draft{ID: shared.NewID(), TenantID: f.tenant, Provider: provider,
		ClientID: "client-of-" + string(provider), SecretEncrypted: "sealed", PreparedBy: f.owner}
	if provider == identityprovider.ProviderEntraID {
		d.DirectoryID = connectionTestDirectory
	}
	if err := f.drafts().Create(context.Background(), d); err != nil {
		t.Fatalf("create the draft: %v", err)
	}
	return f.stored(t, d.ID)
}

func (f *connectionFixture) stored(t *testing.T, id shared.ID) *ssodraft.Draft {
	t.Helper()
	d, err := f.drafts().Get(context.Background(), f.tenant, id)
	if err != nil {
		t.Fatalf("get the draft: %v", err)
	}
	return d
}

func (f *connectionFixture) pass(t *testing.T, d *ssodraft.Draft) *ssodraft.Draft {
	t.Helper()
	workspace := ""
	if d.Provider == identityprovider.ProviderGoogleWorkspace {
		workspace = "example.com"
	}
	ok, err := f.drafts().RecordPass(context.Background(), f.tenant, d.ID, d.Revision,
		ssodraft.Test{By: f.owner, Account: "alex@example.com", WorkspaceDomain: workspace, At: time.Now()})
	if err != nil || !ok {
		t.Fatalf("record the test: %v %v", ok, err)
	}
	return f.stored(t, d.ID)
}

func TestDraft_Stored(t *testing.T) {
	f := newConnectionFixture(t, "draft-stored")
	d := f.draft(t, identityprovider.ProviderEntraID)
	if d.Revision != 1 || d.Test != nil || d.PreparedBy != f.owner || d.DirectoryID != connectionTestDirectory ||
		d.SecretEncrypted != "sealed" || d.PreparedAt.IsZero() || d.SentBackAt != nil {
		t.Fatalf("stored %+v", d)
	}
	expires := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	d.ClientID, d.SecretExpiresOn = "another-client", &expires
	if err := f.drafts().Save(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	got := f.stored(t, d.ID)
	if got.Revision != 2 || got.ClientID != "another-client" || got.SecretExpiresOn == nil || !got.SecretExpiresOn.Equal(expires) {
		t.Fatalf("saved %+v", got)
	}
	list, err := f.drafts().List(context.Background(), f.tenant)
	if err != nil || len(list) != 1 || list[0].ID != d.ID {
		t.Fatalf("list %+v %v", list, err)
	}
}

func TestDraft_OnePerProvider(t *testing.T) {
	f := newConnectionFixture(t, "draft-one")
	first := f.draft(t, identityprovider.ProviderEntraID)
	second := &ssodraft.Draft{ID: shared.NewID(), TenantID: f.tenant, Provider: identityprovider.ProviderEntraID,
		ClientID: "c", SecretEncrypted: "s", DirectoryID: connectionTestDirectory, PreparedBy: f.owner}
	if err := f.drafts().Create(context.Background(), second); !errors.Is(err, ssodraft.ErrExists) {
		t.Fatalf("a second draft: %v", err)
	}
	got, err := f.drafts().GetByProvider(context.Background(), f.tenant, identityprovider.ProviderEntraID)
	if err != nil || got.ID != first.ID {
		t.Fatalf("by provider: %+v %v", got, err)
	}
	f.draft(t, identityprovider.ProviderGoogleWorkspace)
}

func TestDraft_SecondEditorIsTold(t *testing.T) {
	f := newConnectionFixture(t, "draft-editors")
	read := f.draft(t, identityprovider.ProviderEntraID)
	mine, theirs := *read, *read
	mine.ClientID, theirs.ClientID = "mine", "theirs"
	if err := f.drafts().Save(context.Background(), &mine); err != nil {
		t.Fatal(err)
	}
	if err := f.drafts().Save(context.Background(), &theirs); !errors.Is(err, ssodraft.ErrChanged) {
		t.Fatalf("the second save: %v", err)
	}
	if got := f.stored(t, read.ID); got.ClientID != "mine" || got.Revision != 2 {
		t.Fatalf("stored %+v", got)
	}
	if err := f.drafts().Delete(context.Background(), f.tenant, read.ID, 1); !errors.Is(err, ssodraft.ErrChanged) {
		t.Fatalf("discard of an old revision: %v", err)
	}
	if err := f.drafts().Delete(context.Background(), f.tenant, read.ID, 2); err != nil {
		t.Fatal(err)
	}
	if err := f.drafts().Delete(context.Background(), f.tenant, read.ID, 2); !errors.Is(err, ssodraft.ErrNotFound) {
		t.Fatalf("discard twice: %v", err)
	}
}

// An edit drops the test, and the database refuses a row whose test belongs to
// another revision.
func TestApproval_NeedsPassedTestOfSameDraft(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "draft-test-revision")
	d := f.pass(t, f.draft(t, identityprovider.ProviderEntraID))
	if d.Test == nil || d.Test.Account != "alex@example.com" || d.Test.By != f.owner || !d.Tested(time.Now()) {
		t.Fatalf("tested %+v", d.Test)
	}
	if d.Tested(time.Now().Add(ssodraft.TestValidFor + time.Minute)) {
		t.Fatal("a test older than it counts")
	}
	// The same values saved again void it too.
	if err := f.drafts().Save(ctx, d); err != nil {
		t.Fatal(err)
	}
	if got := f.stored(t, d.ID); got.Test != nil || got.Revision != 2 {
		t.Fatalf("after an edit %+v", got)
	}
	f.pass(t, f.stored(t, d.ID))
	_, err := f.db.ExecContext(ctx, `UPDATE tenant_sso_drafts SET revision = revision + 1 WHERE id = $1`, d.ID.String())
	if err == nil || !strings.Contains(err.Error(), "chk_tenant_sso_drafts_tested") {
		t.Fatalf("a write that keeps the test across a revision: %v", err)
	}
}

func TestDraftTest_LateResultDoesNotCount(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "draft-late")
	d := f.draft(t, identityprovider.ProviderEntraID)
	if err := f.drafts().Save(ctx, d); err != nil {
		t.Fatal(err)
	}
	ok, err := f.drafts().RecordPass(ctx, f.tenant, d.ID, 1, ssodraft.Test{By: f.owner, Account: "alex@example.com", At: time.Now()})
	if err != nil || ok {
		t.Fatalf("a test of revision 1: %v %v", ok, err)
	}
	now := f.pass(t, f.stored(t, d.ID))
	if err := f.drafts().ClearPass(ctx, f.tenant, d.ID, 1); err != nil {
		t.Fatal(err)
	}
	if got := f.stored(t, d.ID); got.Test == nil {
		t.Fatal("an old test failing cleared the pass of a newer revision")
	}
	if err := f.drafts().ClearPass(ctx, f.tenant, d.ID, now.Revision); err != nil {
		t.Fatal(err)
	}
	if got := f.stored(t, d.ID); got.Test != nil || got.Revision != now.Revision {
		t.Fatalf("cleared %+v", got)
	}
}

func TestDraft_SentBackAndToldOncePerRevision(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "draft-back")
	d := f.pass(t, f.draft(t, identityprovider.ProviderEntraID))
	for want, call := range []bool{true, false} {
		got, err := f.drafts().MarkNotified(ctx, f.tenant, d.ID, d.Revision)
		if err != nil || got != call {
			t.Fatalf("call %d: %v %v", want, got, err)
		}
	}
	if err := f.drafts().SendBack(ctx, f.tenant, d.ID, d.Revision+1, f.owner); !errors.Is(err, ssodraft.ErrChanged) {
		t.Fatalf("send back another revision: %v", err)
	}
	if err := f.drafts().SendBack(ctx, f.tenant, d.ID, d.Revision, f.owner); err != nil {
		t.Fatal(err)
	}
	got := f.stored(t, d.ID)
	if got.Revision != d.Revision+1 || got.Test != nil || got.SentBackAt == nil || got.SentBackBy != f.owner {
		t.Fatalf("sent back %+v", got)
	}
	if first, err := f.drafts().MarkNotified(ctx, f.tenant, d.ID, got.Revision); err != nil || !first {
		t.Fatalf("a new revision: %v %v", first, err)
	}
}

func TestSSOSettings_CrossTenantDraftStore(t *testing.T) {
	ctx := context.Background()
	f, other := newConnectionFixture(t, "draft-own"), newConnectionFixture(t, "draft-other")
	d := f.pass(t, f.draft(t, identityprovider.ProviderEntraID))
	repo := other.drafts()
	if _, err := repo.Get(ctx, other.tenant, d.ID); !errors.Is(err, ssodraft.ErrNotFound) {
		t.Errorf("get: %v", err)
	}
	if _, err := repo.GetByProvider(ctx, other.tenant, d.Provider); !errors.Is(err, ssodraft.ErrNotFound) {
		t.Errorf("get by provider: %v", err)
	}
	if list, err := repo.List(ctx, other.tenant); err != nil || len(list) != 0 {
		t.Errorf("list: %d %v", len(list), err)
	}
	theirs := *d
	theirs.TenantID, theirs.ClientID = other.tenant, "taken"
	if err := repo.Save(ctx, &theirs); !errors.Is(err, ssodraft.ErrNotFound) {
		t.Errorf("save: %v", err)
	}
	if err := repo.Delete(ctx, other.tenant, d.ID, d.Revision); !errors.Is(err, ssodraft.ErrNotFound) {
		t.Errorf("delete: %v", err)
	}
	if err := repo.SendBack(ctx, other.tenant, d.ID, d.Revision, other.owner); !errors.Is(err, ssodraft.ErrNotFound) {
		t.Errorf("send back: %v", err)
	}
	if ok, err := repo.RecordPass(ctx, other.tenant, d.ID, d.Revision, ssodraft.Test{By: other.owner, Account: "a@example.com", At: time.Now()}); err != nil || ok {
		t.Errorf("record a test: %v %v", ok, err)
	}
	if err := repo.ClearPass(ctx, other.tenant, d.ID, d.Revision); err != nil {
		t.Errorf("clear: %v", err)
	}
	if first, err := repo.MarkNotified(ctx, other.tenant, d.ID, d.Revision); err != nil || first {
		t.Errorf("mark notified: %v %v", first, err)
	}
	got := f.stored(t, d.ID)
	if got.ClientID != d.ClientID || got.Revision != d.Revision || got.Test == nil || got.NotifiedRevision != 0 {
		t.Errorf("another organization changed the draft: %+v", got)
	}
}

func TestDraftSweep_After30Days(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "draft-sweep")
	old := f.draft(t, identityprovider.ProviderEntraID)
	tested := f.draft(t, identityprovider.ProviderGoogleWorkspace)
	age := func(id shared.ID, days int) {
		f.exec(t, `UPDATE tenant_sso_drafts SET updated_at = NOW() - make_interval(days => $2) WHERE id = $1`, id.String(), days)
	}
	age(old.ID, 31)
	age(tested.ID, 31)
	// A test counts as a change.
	f.pass(t, tested)
	removed, err := f.drafts().DeleteStaleForPlatform(ctx, time.Now().Add(-ssodraft.KeptFor), 1000)
	if err != nil {
		t.Fatal(err)
	}
	mine := 0
	for _, d := range removed {
		if d.TenantID != f.tenant {
			continue
		}
		mine++
		if d.ID != old.ID || d.Provider != identityprovider.ProviderEntraID || d.Revision != 1 {
			t.Errorf("removed %+v", d)
		}
	}
	if mine != 1 {
		t.Errorf("removed %d of this organization, want 1", mine)
	}
	if list, err := f.drafts().List(ctx, f.tenant); err != nil || len(list) != 1 || list[0].ID != tested.ID {
		t.Errorf("left: %+v %v", list, err)
	}
}

func TestDraft_GoneWithOrganization(t *testing.T) {
	f := newConnectionFixture(t, "draft-gone")
	d := f.draft(t, identityprovider.ProviderEntraID)
	f.exec(t, `DELETE FROM tenants WHERE id = $1`, f.tenant.String())
	if _, err := f.drafts().Get(context.Background(), f.tenant, d.ID); !errors.Is(err, ssodraft.ErrNotFound) {
		t.Fatalf("after the organization: %v", err)
	}
}

// Turning a connection off, or locking, voids every passed test of the
// organization, so nothing tested before an emergency is turned on after it.
func TestEmergencyOff_VoidsPassedTests(t *testing.T) {
	for name, stop := range map[string]func(*testing.T, *connectionFixture, string){
		"turn off": func(t *testing.T, f *connectionFixture, connection string) { f.turnOff(t, connection, false) },
		"turn off and lock": func(t *testing.T, f *connectionFixture, connection string) {
			f.turnOff(t, connection, true)
		},
		"lock": func(t *testing.T, f *connectionFixture, _ string) {
			f.exec(t, `UPDATE tenant_identity_providers SET is_active = false WHERE tenant_id = $1`, f.tenant.String())
			if _, err := NewSSOLockRepository(&DB{DB: f.db}).Lock(context.Background(), ssolock.LockRequest{
				TenantID: f.tenant, Reason: "directory taken over", By: shared.NewID(), At: time.Now()}); err != nil {
				t.Fatalf("lock: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, other := newConnectionFixture(t, "draft-void"), newConnectionFixture(t, "draft-void-other")
			ip := f.addOIDC(t, connectionTestDirectory)
			before := []*ssodraft.Draft{
				f.pass(t, f.draft(t, identityprovider.ProviderEntraID)),
				f.pass(t, f.draft(t, identityprovider.ProviderGoogleWorkspace)),
			}
			theirs := other.pass(t, other.draft(t, identityprovider.ProviderEntraID))
			stop(t, f, ip.ID())
			for _, was := range before {
				got := f.stored(t, was.ID)
				if got.Test != nil || got.Revision != was.Revision+1 {
					t.Errorf("%s: revision %d, test %+v", was.Provider, got.Revision, got.Test)
				}
			}
			if got := other.stored(t, theirs.ID); got.Test == nil || got.Revision != theirs.Revision {
				t.Errorf("another organization's draft changed: %+v", got)
			}
		})
	}
}
