package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type csvRig struct {
	t      *testing.T
	db     *sql.DB
	imp    *assetapp.AssetImportService
	assets *assetapp.AssetService
	tenant shared.ID
}

func newCSVRig(t *testing.T) *csvRig {
	t.Helper()
	db := openLifecycleDB(t)
	pg := &postgres.DB{DB: db}
	imp, assets := wiredImporter(t, pg, postgres.NewAssetRepository(pg))
	return &csvRig{t: t, db: db, imp: imp, assets: assets, tenant: seedLifecycleTenant(context.Background(), t, db)}
}

// load imports the file and returns the answer as a client reads it.
func (r *csvRig) load(ctx context.Context, tenant shared.ID, file string) map[string]any {
	r.t.Helper()
	res, err := r.imp.ImportCSVAssets(ctx, tenant.String(), strings.NewReader(file))
	if err != nil {
		r.t.Fatal(err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		r.t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		r.t.Fatal(err)
	}
	return out
}

func (r *csvRig) counts(res map[string]any, created, updated, skipped, failed int) {
	r.t.Helper()
	got := [4]any{res["assets_created"], res["assets_updated"], res["assets_skipped"], res["rows_failed"]}
	want := [4]any{float64(created), float64(updated), float64(skipped), float64(failed)}
	if got != want {
		r.t.Fatalf("created/updated/skipped/failed = %v, want %v (answer %v)", got, want, res)
	}
}

// column reads one SQL expression of the tenant's asset.
func (r *csvRig) column(tenant shared.ID, name, expr string) string {
	r.t.Helper()
	var v sql.NullString
	if err := r.db.QueryRowContext(context.Background(),
		`SELECT (`+expr+`)::text FROM assets a WHERE tenant_id = $1 AND name = $2`, tenant.String(), name).Scan(&v); err != nil {
		r.t.Fatalf("%s of %s: %v", expr, name, err)
	}
	return v.String
}

func importConflictsOf(res map[string]any) string {
	var out []string
	list, _ := res["conflicts"].([]any)
	for _, c := range list {
		m, _ := c.(map[string]any)
		out = append(out, fmt.Sprintf("%v:%v", m["row"], m["field"]))
	}
	return strings.Join(out, " ")
}

func errorsOf(res map[string]any) string {
	var out []string
	list, _ := res["errors"].([]any)
	for _, e := range list {
		out = append(out, fmt.Sprint(e))
	}
	return strings.Join(out, "\n")
}

const csvHead = "name,type,description,tags,properties\n"

func TestAssetCSVImport_ExistingAssetFillsEmptyFieldsOnly(t *testing.T) {
	r := newCSVRig(t)
	ctx := context.Background()
	other := seedLifecycleTenant(ctx, t, r.db)
	seed := csvHead +
		`m1.merge.example.com,subdomain,,web,"{""note"":""one""}"` + "\n" +
		"m2.merge.example.com,subdomain,kept,,\n"
	r.load(ctx, r.tenant, seed)
	r.load(ctx, other, seed)
	theirs := storedAssetRow(t, r.db, other, "m1.merge.example.com")

	again := csvHead +
		`m1.merge.example.com,subdomain,filled,prod,"{""note"":""two"",""extra"":""three""}"` + "\n" +
		"m2.merge.example.com,subdomain,different,,\n"
	res := r.load(ctx, r.tenant, again)
	r.counts(res, 0, 1, 1, 0)
	if got := importConflictsOf(res); got != "2:properties.note 3:description" {
		t.Fatalf("conflicts = %q", got)
	}
	if got := r.column(r.tenant, "m1.merge.example.com", "a.description"); got != "filled" {
		t.Fatalf("description = %q", got)
	}
	if got := r.column(r.tenant, "m1.merge.example.com", "a.properties->>'note' || '/' || (a.properties->>'extra')"); got != "one/three" {
		t.Fatalf("properties = %q", got)
	}
	if got := r.column(r.tenant, "m1.merge.example.com", "array_to_string(array(SELECT unnest(a.tags) ORDER BY 1), ',')"); got != "prod,web" {
		t.Fatalf("tags = %q", got)
	}
	if got := r.column(r.tenant, "m2.merge.example.com", "a.description"); got != "kept" {
		t.Fatalf("a value was overwritten: %q", got)
	}
	if got := storedAssetRow(t, r.db, other, "m1.merge.example.com"); got != theirs {
		t.Fatalf("the other organization's asset changed:\n%s\n%s", theirs, got)
	}

	res = r.load(ctx, r.tenant, again)
	r.counts(res, 0, 0, 2, 0)
}

func TestAssetCSVImport_CriticalityOwnerAndUnknownColumns(t *testing.T) {
	r := newCSVRig(t)
	ctx := context.Background()
	head := "name,type,criticality,owner,environment\n"

	res := r.load(ctx, r.tenant, head+"c1.crit.example.com,subdomain,high,ops@example.com,production\n")
	r.counts(res, 1, 0, 0, 0)
	if got := r.column(r.tenant, "c1.crit.example.com", "a.criticality || ' ' || a.owner_ref || ' ' || a.discovery_source"); got != "high ops@example.com import" {
		t.Fatalf("stored = %q", got)
	}
	if got := fmt.Sprint(res["columns_ignored"]); got != "[environment]" {
		t.Fatalf("columns_ignored = %s", got)
	}
	var history int
	if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM asset_state_history h JOIN assets a ON a.id = h.asset_id
		WHERE h.tenant_id = $1 AND a.name = 'c1.crit.example.com' AND h.change_type = 'appeared'`, r.tenant.String()).Scan(&history); err != nil {
		t.Fatal(err)
	}
	if history != 1 {
		t.Fatalf("appeared records = %d", history)
	}

	res = r.load(ctx, r.tenant, head+"c1.crit.example.com,subdomain,low,other@example.com,\n")
	r.counts(res, 0, 0, 1, 0)
	if got := importConflictsOf(res); got != "2:criticality 2:owner" {
		t.Fatalf("conflicts = %q", got)
	}
	if got := r.column(r.tenant, "c1.crit.example.com", "a.criticality || ' ' || a.owner_ref"); got != "high ops@example.com" {
		t.Fatalf("a value was overwritten: %q", got)
	}

	res = r.load(ctx, r.tenant, head+"c2.crit.example.com,subdomain,urgent,,\n")
	r.counts(res, 1, 0, 0, 0)
	if !strings.Contains(errorsOf(res), "criticality") {
		t.Fatalf("an unknown criticality is not reported: %v", res)
	}
}

// An owner a person removed stays removed; an owner never set is filled.
func TestAssetCSVImport_OwnerLockedByAPerson(t *testing.T) {
	r := newCSVRig(t)
	ctx := context.Background()
	r.load(ctx, r.tenant, "name,type\nlocked.own.example.com,subdomain\nfree.own.example.com,subdomain\n")
	id := r.column(r.tenant, "locked.own.example.com", "a.id")
	person := seedActUser(t, r.db).String()
	for _, owner := range []string{"someone@example.com", ""} {
		if _, err := r.assets.UpdateAsset(ctx, id, r.tenant.String(), assetapp.UpdateAssetInput{OwnerRef: &owner, ActorID: person}); err != nil {
			t.Fatal(err)
		}
	}
	res := r.load(ctx, r.tenant, "name,type,owner\nlocked.own.example.com,subdomain,csv@example.com\nfree.own.example.com,subdomain,csv@example.com\n")
	r.counts(res, 0, 1, 1, 0)
	if got := importConflictsOf(res); got != "2:owner" {
		t.Fatalf("conflicts = %q", got)
	}
	if got := r.column(r.tenant, "locked.own.example.com", "coalesce(a.owner_ref,'')"); got != "" {
		t.Fatalf("a locked value changed: %q", got)
	}
	if got := r.column(r.tenant, "free.own.example.com", "a.owner_ref"); got != "csv@example.com" {
		t.Fatalf("owner = %q", got)
	}
}

// A member changes only the assets in their data scope, and the answer for
// one outside it says no more than a refused create does.
func TestAssetCSVImport_DataScope(t *testing.T) {
	r := newCSVRig(t)
	ctx := context.Background()
	r.load(ctx, r.tenant, "name,type,description\nmine.scope.example.com,subdomain,\nhidden.scope.example.com,subdomain,secret words\n")
	member := seedActUser(t, r.db)
	mine, err := shared.IDFromString(r.column(r.tenant, "mine.scope.example.com", "a.id"))
	if err != nil {
		t.Fatal(err)
	}
	grantScope(t, r.db, r.tenant, member, mine)
	hidden := storedAssetRow(t, r.db, r.tenant, "hidden.scope.example.com")

	res := r.load(asCaller(ctx, datascope.Caller{UserID: member.String()}), r.tenant,
		"name,type,description,tags\nmine.scope.example.com,subdomain,d,new\nhidden.scope.example.com,subdomain,d,new\n")
	r.counts(res, 0, 1, 0, 1)
	want := "row 3 (hidden.scope.example.com): not imported: an asset with this name already exists"
	if got := errorsOf(res); got != want {
		t.Fatalf("errors = %q", got)
	}
	if got := importConflictsOf(res); got != "" {
		t.Fatalf("conflicts of a hidden asset: %q", got)
	}
	if got := storedAssetRow(t, r.db, r.tenant, "hidden.scope.example.com"); got != hidden {
		t.Fatalf("an asset outside the data scope changed:\n%s\n%s", hidden, got)
	}
	if got := r.column(r.tenant, "mine.scope.example.com", "a.description"); got != "d" {
		t.Fatalf("description = %q", got)
	}
}

func TestAssetCSVImport_Exclusions(t *testing.T) {
	r := newCSVRig(t)
	ctx := context.Background()
	r.load(ctx, r.tenant, "name,type\nold.out.example.com,subdomain\n")
	if _, err := r.db.ExecContext(ctx, `INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at)
		VALUES ($1, 'domain', '*.out.example.com', 'test', 'active', 'approver', now())`, r.tenant.String()); err != nil {
		t.Fatal(err)
	}
	res := r.load(ctx, r.tenant, "name,type,description\nnew.out.example.com,subdomain,x\nold.out.example.com,subdomain,x\nin.example.com,subdomain,x\n")
	r.counts(res, 1, 1, 0, 1)
	if got := errorsOf(res); got != "row 2 (new.out.example.com): not imported: excluded by a scope exclusion" {
		t.Fatalf("errors = %q", got)
	}
	var n int
	if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM assets WHERE tenant_id = $1 AND name = 'new.out.example.com'`,
		r.tenant.String()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("an excluded asset was created (%d, %v)", n, err)
	}
}

// Every row that is not imported is counted and named; the list is bounded.
func TestAssetCSVImport_EveryRowAccountedFor(t *testing.T) {
	r := newCSVRig(t)
	ctx := context.Background()
	res := r.load(ctx, r.tenant, csvHead+
		`p.acc.example.com,subdomain,,,not json`+"\n"+
		",subdomain,,,\n"+
		"short.acc.example.com\n")
	r.counts(res, 1, 0, 0, 2)
	got := errorsOf(res)
	for _, want := range []string{"row 2 (p.acc.example.com)", "properties", "row 3", "row 4"} {
		if !strings.Contains(got, want) {
			t.Fatalf("errors lack %q:\n%s", want, got)
		}
	}

	var b strings.Builder
	b.WriteString("name,type,tags\n")
	for i := range 150 {
		fmt.Fprintf(&b, "t%03d.acc.example.com,subdomain,%s\n", i, strings.Repeat("x", 80))
	}
	res = r.load(ctx, r.tenant, b.String())
	r.counts(res, 0, 0, 0, 150)
	if list, _ := res["errors"].([]any); len(list) != 100 {
		t.Fatalf("errors listed = %d, want 100", len(list))
	}
}

// A file over the row limit is refused before anything is written: sending it
// again would never reach the rows after the limit.
func TestAssetCSVImport_OverTheRowLimit(t *testing.T) {
	r := newCSVRig(t)
	var b strings.Builder
	b.WriteString("name,type\nfirst.big.example.com,subdomain\n")
	for range 100000 {
		b.WriteString(",\n")
	}
	res, err := r.imp.ImportCSVAssets(context.Background(), r.tenant.String(), strings.NewReader(b.String()))
	if err == nil || !strings.Contains(err.Error(), "100000") || !strings.Contains(err.Error(), "nothing was imported") {
		t.Fatalf("err = %v, result = %+v", err, res)
	}
	if n := countAssets(t, r.db, r.tenant); n != 0 {
		t.Fatalf("stored = %d, want 0", n)
	}
}

// Each existing asset the import changed is reported to the caller, which
// records it as it records an edit.
func TestAssetCSVImport_ReportsEachChangedAsset(t *testing.T) {
	r := newCSVRig(t)
	ctx := context.Background()
	r.load(ctx, r.tenant, "name,type,description\none.upd.example.com,subdomain,\nsame.upd.example.com,subdomain,kept\n")
	var got []string
	_, err := r.imp.ImportCSVAssetsWith(ctx, r.tenant.String(), strings.NewReader(
		"name,type,description,tags\none.upd.example.com,subdomain,d,web\nsame.upd.example.com,subdomain,other,\n"),
		assetapp.ImportOptions{Updated: func(changes []assetapp.ImportedChange) {
			for _, c := range changes {
				got = append(got, c.Name+" "+strings.Join(c.Fields, ","))
			}
		}})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[one.upd.example.com description,tags]" {
		t.Fatalf("reported = %q", got)
	}
}

// More changed rows than one wave of writes, with one asset named twice: every
// row is counted once, and the later row is compared with what the earlier one
// stored.
func TestAssetCSVImport_ManyChangedRows(t *testing.T) {
	r := newCSVRig(t)
	ctx := context.Background()
	var first, second strings.Builder
	first.WriteString("name,type\n")
	second.WriteString("name,type,description\n")
	for i := range 150 {
		fmt.Fprintf(&first, "w%03d.upd.example.com,subdomain\n", i)
		fmt.Fprintf(&second, "w%03d.upd.example.com,subdomain,d%d\n", i, i)
		if i == 10 {
			second.WriteString("w010.upd.example.com,subdomain,another\n")
		}
	}
	r.load(ctx, r.tenant, first.String())
	res, err := r.imp.ImportCSVAssets(ctx, r.tenant.String(), strings.NewReader(second.String()))
	if err != nil {
		t.Fatal(err)
	}
	if res.AssetsUpdated != 150 || res.AssetsSkipped != 1 || res.ConflictsTotal != 1 || res.RowsFailed != 0 {
		t.Fatalf("result = %+v", res)
	}
	// Row 13 of the file is the second row of w010.
	if len(res.Conflicts) != 1 || res.Conflicts[0].Row != 13 || res.Conflicts[0].Field != "description" {
		t.Fatalf("conflicts = %+v", res.Conflicts)
	}
	var wrong int
	if err := r.db.QueryRowContext(ctx,
		`SELECT count(*) FROM assets WHERE tenant_id = $1 AND description <> 'd' || (substr(name, 2, 3)::int)`,
		r.tenant.String()).Scan(&wrong); err != nil {
		t.Fatal(err)
	}
	if wrong != 0 {
		t.Fatalf("%d assets without their row's description", wrong)
	}
}
