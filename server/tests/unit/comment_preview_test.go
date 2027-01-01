package unit

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/activity"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// splitAtByte100 is a comment whose byte 100 falls inside the three-byte
// letter "ế".
var splitAtByte100 = strings.Repeat("a", 99) + "ế sau khi vá lại máy chủ"

// A comment preview is 100 characters, not 100 bytes: both places that keep
// one in the activity feed must leave a Vietnamese letter whole.
func TestCommentPreviewKeepsCharactersWhole(t *testing.T) {
	want := strings.Repeat("a", 99) + "ế..."
	check := func(t *testing.T, a *vulnerability.FindingActivity) {
		t.Helper()
		got, _ := a.Changes()["preview"].(string)
		if !utf8.ValidString(got) || got != want {
			t.Errorf("preview = %q, want %q", got, want)
		}
	}

	t.Run("domain", func(t *testing.T) {
		a, err := vulnerability.NewCommentActivity(shared.NewID(), shared.NewID(), nil,
			vulnerability.ActivityCommentAdded, "c1", splitAtByte100, vulnerability.SourceAPI)
		if err != nil {
			t.Fatal(err)
		}
		check(t, a)
	})

	t.Run("activity service", func(t *testing.T) {
		_, _, findingRepo := newVulnTestService()
		svc := activity.NewFindingActivityService(&recordingActivityRepo{}, findingRepo, logger.NewNop())
		tenantID := shared.NewID()
		findingID := seedCommentFinding(t, findingRepo, tenantID)
		a, err := svc.RecordComment(context.Background(), activity.RecordCommentInput{
			TenantID: tenantID.String(), FindingID: findingID.String(),
			CommentID: "c1", Content: splitAtByte100, Source: "api",
		})
		if err != nil {
			t.Fatal(err)
		}
		check(t, a)
	})
}
