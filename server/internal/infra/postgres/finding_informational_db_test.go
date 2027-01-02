package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// The SQL definition of an informational finding and the Go one say the same
// for every severity with every priority class, unclassified included.
func TestInformational_SQLAndGoAgree(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	classes := []*vulnerability.PriorityClass{nil}
	for _, c := range vulnerability.AllPriorityClasses() {
		classes = append(classes, &c)
	}
	query := `SELECT ` + vulnerability.InformationalSQL("v.severity", "v.class") + `, ` +
		vulnerability.WorkSQL("v.severity", "v.class") + ` FROM (SELECT $1::text AS severity, $2::text AS class) v`
	informational := 0
	for _, sev := range vulnerability.AllSeverities() {
		for _, class := range classes {
			var arg any
			name := "unclassified"
			if class != nil {
				arg, name = string(*class), string(*class)
			}
			var got, work bool
			if err := db.QueryRowContext(ctx, query, string(sev), arg).Scan(&got, &work); err != nil {
				t.Fatal(err)
			}
			want := vulnerability.CountsAsInformational(sev, class)
			if got != want || work == want {
				t.Errorf("%s %s: sql informational %v, work %v; go informational %v", sev, name, got, work, want)
			}
			if want {
				informational++
			}
		}
	}
	// info and none, each unclassified or P3.
	if informational != 4 {
		t.Errorf("informational combinations = %d, want 4", informational)
	}
}

// A finding of severity none that the platform ranks P0 (its CVE is being
// exploited) is work: informational=false keeps it and informational=true
// does not have it.
func TestInformational_ExploitedNoneCounts(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	add := func(of shared.ID, severity, class string, kev bool) shared.ID {
		t.Helper()
		asset, id := shared.NewID(), shared.NewID()
		if _, err := db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`,
			asset.String(), of.String(), "inf-"+asset.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity,
				fingerprint, status, priority_class, is_in_kev)
			VALUES ($1, $2, $3, 'dast', 'nuclei', 'm', $4, $5, 'new', $6, $7)`,
			id.String(), of.String(), asset.String(), severity, "fp-"+id.String(), class, kev); err != nil {
			t.Fatal(err)
		}
		return id
	}
	exploited := add(tenant, "none", "P0", true)
	plain := add(tenant, "none", "P3", false)
	add(other, "none", "P0", true)

	repo := NewFindingRepository(&DB{DB: db})
	actor, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, IsAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		informational bool
		want          shared.ID
	}{{false, exploited}, {true, plain}} {
		spec := &filterspec.Spec{Root: &filterspec.Node{Leaf: &filterspec.Leaf{Field: "informational", Op: filterspec.OpEq, Values: []any{tc.informational}}}}
		w, err := filterspec.Compile(vulnerability.WithFindingDefaults(spec), vulnerability.FindingFields, actor)
		if err != nil {
			t.Fatal(err)
		}
		res, err := repo.ListWhere(ctx, w, pagination.New(1, 50))
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Data) != 1 || res.Data[0].ID() != tc.want {
			ids := []string{}
			for _, f := range res.Data {
				ids = append(ids, f.ID().String())
			}
			t.Errorf("informational=%v lists %v, want %s", tc.informational, ids, tc.want)
		}
	}
}
