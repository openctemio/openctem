package routes

// Assigning everything a filter matches runs in chunks; the person it goes to
// is told once for the whole act, with the whole number.

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func (h *brHarness) assignedNotices(user string) (counts []int) {
	h.t.Helper()
	rows, err := h.db.QueryContext(context.Background(), `SELECT COALESCE((message_params->>'count')::int, 1) FROM notifications
		WHERE tenant_id = $1 AND audience_id = $2 AND notification_type = 'finding_assigned'`, h.tenant.String(), user)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var n int
		if err := rows.Scan(&n); err != nil {
			h.t.Fatal(err)
		}
		counts = append(counts, n)
	}
	if err := rows.Err(); err != nil {
		h.t.Fatal(err)
	}
	return counts
}

func TestBulkByFilter_AssigningTellsOnce_DB(t *testing.T) {
	for _, tc := range []struct {
		name  string
		n     int
		stop  bool
		count int
	}{
		{"three chunks", 250, false, 250},
		{"one more than a chunk", 101, false, 101},
		{"stopped after the first chunk", 250, true, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newBulkRightsHarness(t, true, tc.n)
			h.vuln.SetUserNotificationService(integration.NewNotificationService(
				postgres.NewNotificationRepository(&postgres.DB{DB: h.db}), nil, logger.NewNop()))
			if tc.stop {
				h.once(func() { h.memberStatus(h.tenant.String(), "suspended") })
			}
			h.run(true, "assign", tc.n, map[string]any{"user_id": h.owner.String()})
			if got := h.assignedNotices(h.owner.String()); len(got) != 1 || got[0] != tc.count {
				t.Errorf("notices with counts %v, want one with %d", got, tc.count)
			}
			if got := h.changed(h.assetA, h.assetC); got != tc.count {
				t.Errorf("%d findings assigned, want %d", got, tc.count)
			}
		})
	}
}
