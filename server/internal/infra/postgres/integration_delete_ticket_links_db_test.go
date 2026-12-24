package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	appintegration "github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/pkg/crypto"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Deleting a tracker integration used to delete its issue links with it (the
// ticket_links foreign key cascades), and with them every issue key, last
// status and tracker assignee. Delete is now refused while the integration
// owns links, and "Disconnect and keep history" stops the integration while
// the links stay.

type ticketLinkFixture struct {
	t      *testing.T
	ctx    context.Context
	db     *DB
	repo   *IntegrationRepository
	svc    *appintegration.IntegrationService
	tenant shared.ID
	other  shared.ID
}

func newTicketLinkFixture(t *testing.T) *ticketLinkFixture {
	t.Helper()
	db := openIntegrationDB(t)
	f := &ticketLinkFixture{t: t, ctx: context.Background(), db: db, tenant: shared.NewID(), other: shared.NewID()}
	f.repo = NewIntegrationRepository(db)
	f.svc = appintegration.NewIntegrationService(f.repo, NewIntegrationSCMExtensionRepository(db, f.repo), crypto.NewNoOpEncryptor(), logger.NewNop())
	for _, tid := range []shared.ID{f.tenant, f.other} {
		f.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'ticket link guard', $2)`, tid.String(), "tlg-"+tid.String()[24:])
	}
	t.Cleanup(func() {
		for _, tid := range []shared.ID{f.tenant, f.other} {
			_, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tid.String())
		}
	})
	return f
}

func (f *ticketLinkFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, q, args...); err != nil {
		f.t.Fatalf("%v\n%s", err, q)
	}
}

func (f *ticketLinkFixture) count(q string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRowContext(f.ctx, q, args...).Scan(&n); err != nil {
		f.t.Fatalf("%v\n%s", err, q)
	}
	return n
}

// jira creates a Jira integration of the tenant with credentials and a
// webhook secret.
func (f *ticketLinkFixture) jira(tenant shared.ID) *integrationdom.Integration {
	f.t.Helper()
	intg := integrationdom.NewIntegration(shared.NewID(), tenant, "Jira "+shared.NewID().String()[24:], integrationdom.CategoryTicketing,
		integrationdom.ProviderJira, integrationdom.AuthTypeToken)
	intg.SetCredentials(`{"email":"a@example.com","token":"t"}`)
	intg.SetMetadata(map[string]any{"webhook_secret_encrypted": "s"})
	intg.SetConnected()
	if err := f.repo.Create(f.ctx, intg); err != nil {
		f.t.Fatalf("create integration: %v", err)
	}
	return intg
}

// link gives the integration one issue link on a new finding.
func (f *ticketLinkFixture) link(tenant, integrationID shared.ID, key, state string) {
	f.t.Helper()
	asset, finding := shared.NewID(), shared.NewID()
	f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`, asset.String(), tenant.String(), "h-"+asset.String()[24:])
	f.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		VALUES ($1, $2, $3, 'sca', 'tlg', 'm', 'high', $4, 'new')`, finding.String(), tenant.String(), asset.String(), finding.String())
	f.exec(`INSERT INTO ticket_links (tenant_id, integration_id, finding_id, external_key, url, source, state, last_status)
		VALUES ($1, $2, $3, $4, $5, 'person', $6, 'In Progress')`,
		tenant.String(), integrationID.String(), finding.String(), key, "https://jira.example.com/browse/"+key, state)
}

func TestDeleteIntegration_RefusedWhileItOwnsTicketLinks_DB(t *testing.T) {
	f := newTicketLinkFixture(t)
	intg := f.jira(f.tenant)
	f.link(f.tenant, intg.ID(), "SEC-1", "active")
	f.link(f.tenant, intg.ID(), "SEC-2", "unlinked") // history too

	err := f.svc.DeleteIntegration(f.ctx, intg.ID().String(), f.tenant.String())
	var linked *integrationdom.TicketLinksError
	if !errors.As(err, &linked) || linked.Links != 2 || !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("delete with links: err = %v, want TicketLinksError{2} (a conflict)", err)
	}
	if n := f.count(`SELECT count(*) FROM integrations WHERE id = $1`, intg.ID().String()); n != 1 {
		t.Fatalf("integration rows after refused delete = %d, want 1", n)
	}
	if n := f.count(`SELECT count(*) FROM ticket_links WHERE integration_id = $1`, intg.ID().String()); n != 2 {
		t.Fatalf("links after refused delete = %d, want 2", n)
	}

	// Another tenant cannot learn about it, nor delete it.
	if err := f.svc.DeleteIntegration(f.ctx, intg.ID().String(), f.other.String()); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant delete: err = %v, want not found", err)
	}
}

func TestDeleteIntegration_WithoutLinksStillDeletes_DB(t *testing.T) {
	f := newTicketLinkFixture(t)
	intg := f.jira(f.tenant)
	// A link of another integration of the same tenant does not block it.
	busy := f.jira(f.tenant)
	f.link(f.tenant, busy.ID(), "SEC-9", "active")

	if err := f.svc.DeleteIntegration(f.ctx, intg.ID().String(), f.tenant.String()); err != nil {
		t.Fatalf("delete without links: %v", err)
	}
	if n := f.count(`SELECT count(*) FROM integrations WHERE id = $1`, intg.ID().String()); n != 0 {
		t.Fatalf("integration rows after delete = %d, want 0", n)
	}
	if err := f.svc.DeleteIntegration(f.ctx, intg.ID().String(), f.tenant.String()); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("second delete: err = %v, want not found", err)
	}
}

func TestDisconnectKeepHistory_KeepsLinksDropsCredentials_DB(t *testing.T) {
	f := newTicketLinkFixture(t)
	intg := f.jira(f.tenant)
	f.link(f.tenant, intg.ID(), "SEC-1", "active")

	// Another tenant gets not found and changes nothing.
	if _, err := f.svc.DisconnectKeepHistory(f.ctx, intg.ID().String(), f.other.String()); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant disconnect: err = %v, want not found", err)
	}
	if got, _ := f.repo.GetByID(f.ctx, intg.ID()); got.Status() != integrationdom.StatusConnected || got.CredentialsEncrypted() == "" {
		t.Fatalf("cross-tenant disconnect changed the integration: status %s", got.Status())
	}

	out, err := f.svc.DisconnectKeepHistory(f.ctx, intg.ID().String(), f.tenant.String())
	if err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	if out.Status() != integrationdom.StatusDisabled || out.StatusCode() != integrationdom.StatusCodeDisconnectedKeepHistory {
		t.Fatalf("after disconnect: status %s code %s", out.Status(), out.StatusCode())
	}
	got, err := f.repo.GetByID(f.ctx, intg.ID())
	if err != nil {
		t.Fatal(err)
	}
	if got.Status() != integrationdom.StatusDisabled || got.CredentialsEncrypted() != "" {
		t.Fatalf("stored: status %s, credentials kept = %v", got.Status(), got.CredentialsEncrypted() != "")
	}
	if _, ok := got.Metadata()["webhook_secret_encrypted"]; ok {
		t.Fatal("the inbound webhook secret must be removed")
	}
	// The link, its key, URL and last status stay.
	if n := f.count(`SELECT count(*) FROM ticket_links WHERE integration_id = $1 AND external_key = 'SEC-1'
		AND last_status = 'In Progress' AND url LIKE '%/browse/SEC-1'`, intg.ID().String()); n != 1 {
		t.Fatalf("link after disconnect: %d rows, want 1", n)
	}
	// A signed inbound delivery is no longer accepted.
	if _, err := f.svc.VerifyJiraDelivery(f.ctx, intg.ID(), []byte(`{}`), "sha256=00"); err == nil {
		t.Fatal("a disconnected integration must refuse inbound deliveries")
	}
	// Delete is still refused: the history stays.
	var linked *integrationdom.TicketLinksError
	if err := f.svc.DeleteIntegration(f.ctx, intg.ID().String(), f.tenant.String()); !errors.As(err, &linked) {
		t.Fatalf("delete after disconnect: err = %v, want TicketLinksError", err)
	}
}

func TestDisconnectKeepHistory_OnlyTicketing_DB(t *testing.T) {
	f := newTicketLinkFixture(t)
	scm := integrationdom.NewIntegration(shared.NewID(), f.tenant, "GitHub", integrationdom.CategorySCM,
		integrationdom.ProviderGitHub, integrationdom.AuthTypeToken)
	if err := f.repo.Create(f.ctx, scm); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.DisconnectKeepHistory(f.ctx, scm.ID().String(), f.tenant.String()); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("disconnect of an SCM integration: err = %v, want validation", err)
	}
}

// A link that commits while a delete is running is never lost: the delete
// locks the integration row, the link's insert waits on that lock through
// its foreign key, and the delete then counts the link and refuses.
func TestDeleteIntegration_LinkCommittedDuringDeleteSurvives_DB(t *testing.T) {
	f := newTicketLinkFixture(t)
	intg := f.jira(f.tenant)
	asset, finding := shared.NewID(), shared.NewID()
	f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`, asset.String(), f.tenant.String(), "h-"+asset.String()[24:])
	f.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		VALUES ($1, $2, $3, 'sca', 'tlg', 'm', 'high', $4, 'new')`, finding.String(), f.tenant.String(), asset.String(), finding.String())

	// The link is written, not yet committed: its foreign key holds a
	// key-share lock on the integration row.
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(f.ctx, `INSERT INTO ticket_links (tenant_id, integration_id, finding_id, external_key, url, source, state, last_status)
		VALUES ($1, $2, $3, 'SEC-9', 'https://jira.example.com/browse/SEC-9', 'person', 'active', 'To Do')`,
		f.tenant.String(), intg.ID().String(), finding.String()); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- f.repo.Delete(f.ctx, f.tenant, intg.ID()) }()
	// The delete is waiting for the row (it must not finish first).
	select {
	case err := <-done:
		t.Fatalf("delete finished while the link was being written: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var deleteErr error
	select {
	case deleteErr = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("delete did not finish")
	}
	// What a person loses comes first: the link, with its issue key.
	if n := f.count(`SELECT count(*) FROM ticket_links WHERE tenant_id = $1 AND integration_id = $2 AND external_key = 'SEC-9'`,
		f.tenant.String(), intg.ID().String()); n != 1 {
		t.Errorf("issue link SEC-9 is lost: %d links after the delete, want 1", n)
	}
	if n := f.count(`SELECT count(*) FROM integrations WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), intg.ID().String()); n != 1 {
		t.Errorf("the connection is gone although an issue link was made")
	}
	var linked *integrationdom.TicketLinksError
	if !errors.As(deleteErr, &linked) || linked.Links != 1 {
		t.Errorf("delete after the link committed: %v, want TicketLinksError{1}", deleteErr)
	}
}
