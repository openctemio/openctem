package integration

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	integrationapp "github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/infra/websocket"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The notice of a new comment carries a preview. A preview cut inside a
// Vietnamese letter is invalid UTF-8, which PostgreSQL refuses, so the
// assignee would never hear of the comment.
func TestCommentNoticeIsStoredForVietnameseText_DB(t *testing.T) {
	sqlDB := setupTestDB(t)
	t.Cleanup(func() { _ = sqlDB.Close() })
	db := &postgres.DB{DB: sqlDB}
	log := logger.NewNop()

	tenantID := createTestTenant(t, sqlDB, "commentpreview")
	t.Cleanup(func() { cleanupTestData(sqlDB, tenantID) })
	assignee := scimTestOwner(t, sqlDB, tenantID, "member")
	author := scimTestOwner(t, sqlDB, tenantID, "admin")
	assetID := createTestAsset(t, sqlDB, tenantID, "preview.example.com")
	findingID := createTestFinding(t, sqlDB, tenantID, assetID, "preview")
	if _, err := sqlDB.ExecContext(t.Context(), `UPDATE findings SET assigned_to = $1 WHERE tenant_id = $2 AND id = $3`,
		assignee.String(), tenantID.String(), findingID.String()); err != nil {
		t.Fatal(err)
	}

	svc := findingapp.NewVulnerabilityService(nil, postgres.NewFindingRepository(db), log)
	svc.SetCommentRepository(postgres.NewFindingCommentRepository(db))
	svc.SetUserNotificationService(integrationapp.NewNotificationService(
		postgres.NewNotificationRepository(db), websocket.NewHub(log), log))

	content := strings.Repeat("a", 99) + "ế sau khi vá lại máy chủ"
	if _, err := svc.AddFindingComment(context.Background(),
		tenantID.String(), findingID.String(), author.String(), content); err != nil {
		t.Fatal(err)
	}

	var body string
	if err := sqlDB.QueryRowContext(t.Context(),
		`SELECT body FROM notifications WHERE tenant_id = $1 AND audience_id = $2`,
		tenantID.String(), assignee.String()).Scan(&body); err != nil {
		t.Fatalf("the assignee has no stored notice: %v", err)
	}
	if want := strings.Repeat("a", 99) + "ế..."; !utf8.ValidString(body) || body != want {
		t.Errorf("notice body = %q, want %q", body, want)
	}
}
