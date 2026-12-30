package ingest

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type dueReports struct {
	ingestreport.Repository
	due   []ingestreport.FailedReport
	ran   []shared.ID
	stuck shared.ID // cannot be queued
	reads int
}

func (r *dueReports) DueToRunAgain(_ context.Context, _ time.Time, _ string, skip []shared.ID, limit int) ([]ingestreport.FailedReport, error) {
	r.reads++
	var out []ingestreport.FailedReport
	for _, f := range r.due {
		if len(out) < limit && !slices.Contains(skip, f.TenantID) && !slices.Contains(r.ran, f.ID) {
			out = append(out, f)
		}
	}
	return out, nil
}

func (r *dueReports) RunAgain(_ context.Context, f ingestreport.FailedReport, a ingestreport.Attempt) (bool, error) {
	if !a.Automatic || a.Version != "v2" {
		return false, errors.New("not the server's own attempt")
	}
	if f.ID == r.stuck {
		return false, errors.New("step locked")
	}
	r.ran = append(r.ran, f.ID)
	return true, nil
}

// An organization at its queue limit, or with a report that cannot be queued,
// waits and does not hold up the others; the look is bounded and at most one a
// minute.
func TestRunFailedAgain_OneFullOrganizationDoesNotHoldUpTheOthers(t *testing.T) {
	full, stuck, other := shared.NewID(), shared.NewID(), shared.NewID()
	reports := &dueReports{stuck: shared.NewID()}
	for range 3 * runAgainBatch {
		reports.due = append(reports.due, ingestreport.FailedReport{ID: shared.NewID(), TenantID: full})
	}
	reports.due = append(reports.due, ingestreport.FailedReport{ID: reports.stuck, TenantID: stuck}, ingestreport.FailedReport{ID: shared.NewID(), TenantID: other})
	want := reports.due[len(reports.due)-1].ID
	now := time.Now()
	p := &V2JobProcessor{reports: reports, logger: logger.NewNop(), now: func() time.Time { return now }}

	p.runFailedAgain(context.Background())
	if reports.reads != 0 {
		t.Fatal("runs failed reports again without a queue limit to ask")
	}
	p.SetRunAgain(func(_ context.Context, tenant shared.ID) error {
		if tenant == full {
			return errors.New("queue full")
		}
		return nil
	}, "v2")
	p.runFailedAgain(context.Background())
	if len(reports.ran) != 1 || reports.ran[0] != want {
		t.Fatalf("ran %v, want only %s", reports.ran, want)
	}
	reads := reports.reads
	p.runFailedAgain(context.Background())
	if reports.reads != reads {
		t.Error("looked twice within a minute")
	}

	reports.due, reports.ran = nil, nil
	for range 2 * runAgainPasses * runAgainBatch {
		reports.due = append(reports.due, ingestreport.FailedReport{ID: shared.NewID(), TenantID: other})
	}
	now = now.Add(runAgainEvery)
	p.runFailedAgain(context.Background())
	if len(reports.ran) != runAgainPasses*runAgainBatch {
		t.Errorf("one look ran %d reports, want %d", len(reports.ran), runAgainPasses*runAgainBatch)
	}
}

func TestAsOldReport(t *testing.T) {
	received := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct{ made, want time.Time }{
		"its own time":         {received.Add(-time.Hour), received.Add(-time.Hour)},
		"no time":              {time.Time{}, received},
		"a clock that is fast": {received.Add(time.Hour), received},
	} {
		r := &ctis.Report{Metadata: ctis.ReportMetadata{GeneratedAt: c.made}}
		if asOldReport(r, received); !r.Metadata.GeneratedAt.Equal(c.want) {
			t.Errorf("%s: seen at %s, want %s", name, r.Metadata.GeneratedAt, c.want)
		}
	}
}
