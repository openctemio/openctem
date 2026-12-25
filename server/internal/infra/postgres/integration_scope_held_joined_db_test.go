package postgres

import (
	"context"
	"testing"

	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Every reader of an integration says whether its scope waits for somebody,
// the lists joined with an extension too.
func TestIntegrationScopeHeld_JoinedReads_DB(t *testing.T) {
	ctx := context.Background()
	db := openIntegrationDB(t)
	repo := NewIntegrationRepository(db)
	tenantID := shared.NewID()
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM integrations WHERE tenant_id = $1`, tenantID.String())
	})
	_, _ = db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'scope held test', $2) ON CONFLICT DO NOTHING`,
		tenantID.String(), "sh-"+tenantID.String()[:8])

	scm := integrationdom.NewIntegration(shared.NewID(), tenantID, "GitHub held", integrationdom.CategorySCM,
		integrationdom.ProviderGitHub, integrationdom.AuthTypeToken)
	chat := integrationdom.NewIntegration(shared.NewID(), tenantID, "Slack held", integrationdom.CategoryNotification,
		integrationdom.ProviderSlack, integrationdom.AuthTypeToken)
	for _, i := range []*integrationdom.Integration{scm, chat} {
		if err := repo.Create(ctx, i); err != nil {
			t.Fatalf("create: %v", err)
		}
	}
	read := func() map[string]bool {
		t.Helper()
		withSCM, err := NewIntegrationSCMExtensionRepository(db, repo).ListIntegrationsWithSCM(ctx, tenantID)
		if err != nil || len(withSCM) != 1 {
			t.Fatalf("scm list: %d rows, %v", len(withSCM), err)
		}
		withChat, err := NewIntegrationNotificationExtensionRepository(db, repo).ListIntegrationsWithNotification(ctx, tenantID)
		if err != nil || len(withChat) != 1 {
			t.Fatalf("notification list: %d rows, %v", len(withChat), err)
		}
		return map[string]bool{"scm": withSCM[0].ScopeHeldAt() != nil, "notification": withChat[0].ScopeHeldAt() != nil}
	}

	if got := read(); got["scm"] || got["notification"] {
		t.Errorf("not held, read as held: %v", got)
	}
	if _, err := db.ExecContext(ctx, `UPDATE integrations SET scope_held_at = now() WHERE tenant_id = $1`, tenantID.String()); err != nil {
		t.Fatal(err)
	}
	if got := read(); !got["scm"] || !got["notification"] {
		t.Errorf("held, read as not held: %v", got)
	}
}
