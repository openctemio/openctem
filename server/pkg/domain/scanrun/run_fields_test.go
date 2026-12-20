package scanrun

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

var strictRuns = filterspec.Options{Unknown: filterspec.UnknownStrict, Extra: []string{"include_system"}}

func compileRuns(t *testing.T, q string, includeSystem, hideFindingRuns bool) *filterspec.Where {
	t.Helper()
	vals, err := url.ParseQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := filterspec.ParseValues(vals, RunFields, strictRuns)
	if err != nil {
		t.Fatalf("parse %q: %v", q, err)
	}
	a, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: shared.NewID()})
	if err != nil {
		t.Fatal(err)
	}
	w, err := filterspec.Compile(RunListRules(spec, includeSystem, hideFindingRuns), RunFields, a)
	if err != nil {
		t.Fatalf("compile %q: %v", q, err)
	}
	return w
}

func TestRunsListCompile_TenantFirstAndRules(t *testing.T) {
	for _, c := range []struct {
		name, query     string
		includeSystem   bool
		hideFindingRuns bool
		want, notWant   []string
	}{
		{"system runs hidden by default", "", false, false, []string{"system"}, []string{"retest"}},
		{"include_system lists them", "", true, false, nil, []string{"system", "retest"}},
		{"naming a kind lists them", "kind=system", false, false, []string{"system"}, []string{"retest"}},
		{"kind_not is not naming a kind", "kind_not=scan", false, false, []string{"system", "scan"}, nil},
		{"finding runs hidden for a caller without findings", "", true, true, []string{"retest", "validation"}, []string{"system"}},
		{"both", "", false, true, []string{"system", "retest", "validation"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := compileRuns(t, c.query, c.includeSystem, c.hideFindingRuns)
			if !strings.HasPrefix(w.SQL, "scan_runs.tenant_id = $1") {
				t.Errorf("tenant predicate not first: %s", w.SQL)
			}
			args := fmt.Sprint(w.Args...)
			for _, v := range c.want {
				if !strings.Contains(args, v) {
					t.Errorf("%q is not bound: %v", v, w.Args)
				}
			}
			for _, v := range c.notWant {
				if strings.Contains(args, v) {
					t.Errorf("%q is bound: %v", v, w.Args)
				}
			}
		})
	}
}

func TestRunsOrigin_PinsTenantOnBothSides(t *testing.T) {
	if !strings.Contains(managedScanSQL, "ms.tenant_id = scan_runs.tenant_id") {
		t.Errorf("origin template does not pin the scan to the run's tenant: %s", managedScanSQL)
	}
}

func TestRunsValuesAreBound(t *testing.T) {
	seeds := []string{`'; DROP TABLE scan_runs; --`, `" OR 1=1`, "x'); SELECT pg_sleep(10); --"}
	for _, s := range seeds {
		vals := url.Values{"status": {s}}
		_, err := filterspec.ParseValues(vals, RunFields, strictRuns)
		if err == nil {
			t.Errorf("status=%q was accepted", s)
			continue
		}
		fe, ok := filterspec.AsError(err)
		if !ok {
			t.Fatal(err)
		}
		if strings.Contains(fe.Error(), s) {
			t.Errorf("error echoes the value: %v", fe)
		}
	}
}

func TestRunsSortFieldsKeepOldNames(t *testing.T) {
	for _, n := range RunListSortFields() {
		f, ok := RunFields.Field(n)
		if !ok || !f.Sortable {
			t.Errorf("sort field %s of the old list is not sortable in the registry", n)
		}
	}
}

// GET /scan-runs?sensor_id=: the runs a sensor took a task of. The
// subquery reads only the run's own tenant's commands, the ids are bound,
// and a value that is not an id is refused.
func TestRunsSensorFilter(t *testing.T) {
	if !strings.Contains(runSensorSQL, "rc.tenant_id = scan_runs.tenant_id") {
		t.Fatalf("sensor filter does not pin the commands to the run's tenant: %s", runSensorSQL)
	}
	sensor := shared.NewID().String()
	w := compileRuns(t, "sensor_id="+sensor, false, false)
	if !strings.HasPrefix(w.SQL, "scan_runs.tenant_id = $1") {
		t.Errorf("tenant predicate not first: %s", w.SQL)
	}
	if !strings.Contains(w.SQL, "EXISTS (SELECT 1 FROM commands rc") || strings.Contains(w.SQL, sensor) {
		t.Errorf("sensor filter not compiled to a bound subquery: %s", w.SQL)
	}
	if !strings.Contains(fmt.Sprint(w.Args...), sensor) {
		t.Errorf("sensor id is not bound: %v", w.Args)
	}
	if w := compileRuns(t, "sensor_id_not="+sensor, false, false); !strings.Contains(w.SQL, "NOT EXISTS (SELECT 1 FROM commands rc") {
		t.Errorf("sensor_id_not not compiled: %s", w.SQL)
	}
	if _, err := filterspec.ParseValues(url.Values{"sensor_id": {"not-an-id' OR 1=1"}}, RunFields, strictRuns); err == nil {
		t.Error("a sensor_id that is not an id must be refused")
	}
}
