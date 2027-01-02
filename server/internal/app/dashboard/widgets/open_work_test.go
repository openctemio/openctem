package widgets

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// workReads records the filter of every read of open findings.
type workReads struct {
	*storyFacts
	filters []dashboard.WidgetFilter
}

func (r *workReads) CountOpen(ctx context.Context, s dashboard.ReadScope, w dashboard.WidgetFilter, gb []dashboard.Dimension) ([]dashboard.CountRow, error) {
	r.filters = append(r.filters, w)
	return r.storyFacts.CountOpen(ctx, s, w, gb)
}

func (r *workReads) SLAWithin(ctx context.Context, s dashboard.ReadScope, w dashboard.WidgetFilter) (int64, int64, error) {
	r.filters = append(r.filters, w)
	return r.storyFacts.SLAWithin(ctx, s, w)
}

func (r *workReads) Days(ctx context.Context, s dashboard.ReadScope, w dashboard.WidgetFilter, by dashboard.Dimension, from, to time.Time) ([]dashboard.DayRow, error) {
	r.filters = append(r.filters, w)
	return r.storyFacts.Days(ctx, s, w, by, from, to)
}

func (r *workReads) Rank(ctx context.Context, s dashboard.ReadScope, k dashboard.RankKind, w dashboard.WidgetFilter, n int) ([]dashboard.RankItem, error) {
	r.filters = append(r.filters, w)
	return r.storyFacts.Rank(ctx, s, k, w, n)
}

func readMetric(t *testing.T, id string, filter dashboard.WidgetFilter, groupBy ...dashboard.Dimension) (*WidgetValue, []dashboard.WidgetFilter) {
	t.Helper()
	m, ok := dashboard.LookupMetric(id)
	if !ok {
		t.Fatalf("no metric %s", id)
	}
	facts := &workReads{storyFacts: richFacts()}
	s := NewService(nil, nil, facts, nil)
	spec := dashboard.WidgetSpec{}
	spec.Data.Filter, spec.Data.GroupBy = filter, groupBy
	v := &WidgetValue{}
	if err := s.metric(context.Background(), v, m, spec, dashboard.ReadScope{TenantID: shared.NewID()}); err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	return v, facts.filters
}

// Informational findings are counted apart: every figure of open findings on
// a dashboard leaves them out, and its link says so.
func TestDashboardFiguresCountWorkOnly(t *testing.T) {
	for _, id := range []string{"findings.open", "exposure.priority_open", "intel.kev_open",
		"exposure.open_by_priority", "exposure.flow", "exposure.kpis", "exposure.levers", "sla.within", "fix.next"} {
		_, filters := readMetric(t, id, dashboard.WidgetFilter{})
		if len(filters) == 0 {
			t.Errorf("%s: no read of open findings", id)
		}
		for _, f := range filters {
			if !f.Work && len(f.Severity) == 0 {
				t.Errorf("%s: read with informational findings: %+v", id, f)
			}
		}
	}

	// Age bands are split by severity, so they have informational findings.
	_, bands := readMetric(t, "findings.age_bands", dashboard.WidgetFilter{})
	if len(bands) == 0 {
		t.Error("findings.age_bands: no read of open findings")
	}
	for _, f := range bands {
		if f.Work {
			t.Errorf("findings.age_bands is split by severity, read work only: %+v", f)
		}
	}

	v, _ := readMetric(t, "findings.open", dashboard.WidgetFilter{})
	if !strings.Contains(v.Drill, "informational=false") {
		t.Errorf("the link of the open count is %q", v.Drill)
	}

	// A widget that asks by severity sees every finding of that severity.
	_, filters := readMetric(t, "findings.open", dashboard.WidgetFilter{Severity: []string{"info"}})
	for _, f := range filters {
		if f.Work {
			t.Errorf("asked for info, read work only: %+v", f)
		}
	}
	v, filters = readMetric(t, "findings.open", dashboard.WidgetFilter{}, dashboard.DimSeverity)
	for _, f := range filters {
		if f.Work {
			t.Errorf("grouped by severity, read work only: %+v", f)
		}
	}
	if !strings.Contains(v.Drill, "informational=true") {
		t.Errorf("the link of the count by severity is %q", v.Drill)
	}
}
