package finding

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type oneOutbox struct{ got []outbox.EnqueueParams }

func (o *oneOutbox) EnqueueInTx(_ context.Context, _ *sql.Tx, p outbox.EnqueueParams) error {
	o.got = append(o.got, p)
	return nil
}

func TestScoringSummary_TitleAndLink(t *testing.T) {
	for _, tc := range []struct {
		impact               scoring.ChangeImpact
		title, url, severity string
	}{
		{scoring.ChangeImpact{Checked: 900, Changed: 230, Raised: 210, RaisedToP0: 200, Lowered: 20},
			"200 findings became P0", "/findings?p0_by_scoring_change=42&practice=all&state=all", "critical"},
		{scoring.ChangeImpact{Checked: 9, Changed: 1, Raised: 1, RaisedToP0: 1},
			"1 finding became P0", "/findings?p0_by_scoring_change=42&practice=all&state=all", "critical"},
		{scoring.ChangeImpact{Checked: 9, Changed: 3, Raised: 3},
			"3 findings changed priority", "/findings?sort=-priority", "high"},
	} {
		box := &oneOutbox{}
		s := scoring.ChangeSummary{TenantID: shared.NewID(), ChangeID: 42, Source: "platform_model", ChangeImpact: tc.impact}
		if err := NewOutboxScoringSummaryPublisher(box, nil).PublishScoringSummaryInTx(t.Context(), nil, s); err != nil || len(box.got) != 1 {
			t.Fatalf("%d messages, %v", len(box.got), err)
		}
		if p := box.got[0]; !strings.Contains(p.Title, tc.title) || p.URL != tc.url || p.Severity != tc.severity {
			t.Errorf("got %q, %s, %s; want %q, %s, %s", p.Title, p.URL, p.Severity, tc.title, tc.url, tc.severity)
		}
		if !strings.Contains(box.got[0].Body, "Settings, Risk scoring") {
			t.Errorf("the summary of a new model does not say where its assets are: %q", box.got[0].Body)
		}
	}
}
