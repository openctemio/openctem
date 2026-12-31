package postgres

// When a package list was made decides what it may change and what it proves.
// Spec: server/docs/specs/package-list-times.md. Requires DATABASE_URL.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
)

const lockfile = "package-lock.json"

type listFixture struct {
	t             *testing.T
	db            *sql.DB
	w             *SoftwarePackageWriter
	tenant, asset shared.ID
	sfx           string
	now           time.Time
}

func newListFixture(t *testing.T) *listFixture {
	t.Helper()
	db := catalogTestDB(t)
	tenant := seedTestTenant(context.Background(), t, db)
	return &listFixture{t: t, db: db, w: NewSoftwarePackageWriter(&DB{DB: db}), tenant: tenant,
		asset: seedTestAsset(context.Background(), t, db, tenant), sfx: shared.NewID().String()[:8],
		now: time.Unix(time.Now().Unix(), 0).UTC()}
}

func (x *listFixture) day(n int) time.Time { return x.now.AddDate(0, 0, n) }

func (x *listFixture) node(name, file string) software.PackageNode {
	n := pkgNode(x.t, "pkg:npm/"+name+"-"+x.sfx+"@1.0.0", name, "direct")
	n.Location = file
	return n
}

type list struct {
	channel  string // an SBOM upload when empty
	at       time.Time
	complete bool
	partial  bool
	addOnly  bool
	names    []string
}

func (x *listFixture) snapshot(asset shared.ID, l list) software.PackageSnapshot {
	if l.channel == "" {
		l.channel = software.ChannelSBOMUpload
	}
	s := software.PackageSnapshot{AssetID: asset, Channel: l.channel, Replace: !l.addOnly, Partial: l.partial,
		ObservedAt: l.at, Complete: l.complete}
	for _, n := range l.names {
		s.Packages = append(s.Packages, x.node(n, lockfile))
	}
	return s
}

func (x *listFixture) writeTo(asset shared.ID, l list) software.PackageWriteResult {
	x.t.Helper()
	res, err := x.w.WritePackages(context.Background(), x.tenant, x.snapshot(asset, l))
	if err != nil {
		x.t.Fatal(err)
	}
	return res
}

func (x *listFixture) write(l list) software.PackageWriteResult {
	x.t.Helper()
	return x.writeTo(x.asset, l)
}

// names are the asset's packages in the file, sorted.
func (x *listFixture) names(asset shared.ID, file string) []string {
	x.t.Helper()
	rows, err := x.db.QueryContext(context.Background(), `SELECT split_part(p.purl_name, '-', 1) FROM asset_software s
		JOIN software_products p ON p.id = s.product_id
		WHERE s.tenant_id = $1 AND s.asset_id = $2 AND s.location = $3 ORDER BY 1`, x.tenant.String(), asset.String(), file)
	if err != nil {
		x.t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			x.t.Fatal(err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		x.t.Fatal(err)
	}
	return out
}

func (x *listFixture) wantNames(step string, want ...string) {
	x.t.Helper()
	if got := x.names(x.asset, lockfile); !slices.Equal(got, want) {
		x.t.Fatalf("%s: packages = %v, want %v", step, got, want)
	}
}

// times are the list row of a source; ok is false without one.
func (x *listFixture) times(asset shared.ID, channel string) (observed, complete time.Time, ok bool) {
	x.t.Helper()
	var o, c sql.NullTime
	err := x.db.QueryRowContext(context.Background(), `SELECT observed_at, complete_observed_at FROM asset_package_lists
		WHERE tenant_id = $1 AND asset_id = $2 AND channel = $3 AND location = $4`,
		x.tenant.String(), asset.String(), channel, lockfile).Scan(&o, &c)
	if errors.Is(err, sql.ErrNoRows) {
		return observed, complete, false
	}
	if err != nil {
		x.t.Fatal(err)
	}
	return o.Time.UTC(), c.Time.UTC(), true
}

func (x *listFixture) wantTimes(step, channel string, observed, complete time.Time) {
	x.t.Helper()
	o, c, ok := x.times(x.asset, channel)
	if !ok || !o.Equal(observed) || !c.Equal(complete) {
		x.t.Fatalf("%s: %s list = observed %v, complete %v (row %v), want %v and %v", step, channel, o, c, ok, observed, complete)
	}
}

func (x *listFixture) packageTime(name string) time.Time {
	x.t.Helper()
	var at sql.NullTime
	if err := x.db.QueryRowContext(context.Background(), `SELECT s.observed_at FROM asset_software s
		JOIN software_products p ON p.id = s.product_id WHERE s.tenant_id = $1 AND s.asset_id = $2 AND p.purl_name = $3`,
		x.tenant.String(), x.asset.String(), name+"-"+x.sfx).Scan(&at); err != nil {
		x.t.Fatal(err)
	}
	return at.Time.UTC()
}

var noTime time.Time

func TestPackageListTimes_OlderListChangesNothing_DB(t *testing.T) {
	x := newListFixture(t)
	x.write(list{at: x.day(-1), complete: true, names: []string{"app", "new"}})
	res := x.write(list{at: x.day(-5), complete: true, names: []string{"app", "old"}})
	x.wantNames("older list after newer", "app", "new")
	x.wantTimes("older list after newer", software.ChannelSBOMUpload, x.day(-1), x.day(-1))
	if res.OlderLists != 1 || res.OlderPackages != 2 || res.Links != 0 || res.Removed != 0 ||
		res.KnownListAt == nil || !res.KnownListAt.Equal(x.day(-1)) {
		t.Fatalf("result = %+v, want the skipped file, its 2 entries and the newest known time", res)
	}

	// The same list again, and a newer one, are taken.
	if res := x.write(list{at: x.day(-1), complete: true, names: []string{"app", "new"}}); res.OlderLists != 0 || res.Links != 2 {
		t.Fatalf("the same list again = %+v", res)
	}
	x.write(list{at: x.now, complete: true, names: []string{"app"}})
	x.wantNames("newest list", "app")
	x.wantTimes("newest list", software.ChannelSBOMUpload, x.now, x.now)
}

// A report may name several files: only the older one is left out.
func TestPackageListTimes_OnlyTheOlderFileIsSkipped_DB(t *testing.T) {
	x := newListFixture(t)
	x.write(list{at: x.day(-1), names: []string{"new"}})
	s := x.snapshot(x.asset, list{at: x.day(-3), names: []string{"old"}})
	s.Packages = append(s.Packages, x.node("other", "sub/"+lockfile))
	res, err := x.w.WritePackages(context.Background(), x.tenant, s)
	if err != nil || res.OlderLists != 1 || res.Links != 1 {
		t.Fatalf("result = %+v, %v", res, err)
	}
	x.wantNames("mixed report", "new")
	if got := x.names(x.asset, "sub/"+lockfile); !slices.Equal(got, []string{"other"}) {
		t.Fatalf("the file without a newer list = %v", got)
	}
}

// Another source has its own order: its older list is not refused, but does
// not remove what a newer list saw.
func TestPackageListTimes_SourcesAreOrderedOnTheirOwn_DB(t *testing.T) {
	x := newListFixture(t)
	x.write(list{at: x.day(-9), names: []string{"app"}})
	x.write(list{channel: software.ChannelSensor, at: x.day(-1), complete: true, names: []string{"app", "new"}})
	// The upload takes "new" over, dated before the sensor saw it.
	if res := x.write(list{at: x.day(-3), names: []string{"app", "new"}}); res.OlderLists != 0 {
		t.Fatalf("an older list of another source was refused: %+v", res)
	}
	if got := x.packageTime("new"); !got.Equal(x.day(-1)) {
		t.Fatalf("time of the package = %v, want the newest one stated", got)
	}
	x.write(list{at: x.day(-2), names: []string{"app"}})
	x.wantNames("list from before the sensor's", "app", "new")
	x.wantTimes("nothing was removed", software.ChannelSensor, x.day(-1), x.day(-1))
	x.write(list{at: x.now, names: []string{"app"}})
	x.wantNames("list from after the sensor's", "app")
}

func TestPackageListTimes_WithoutATime_DB(t *testing.T) {
	x := newListFixture(t)
	x.write(list{at: x.day(-2), complete: true, names: []string{"app", "kept", "old"}})
	// Add only, no time: what it names loses its time, the rest keeps it.
	x.write(list{addOnly: true, names: []string{"app", "new"}})
	x.wantNames("undated addition", "app", "kept", "new", "old")
	if got := x.packageTime("app"); !got.IsZero() {
		t.Fatalf("a package named by an undated list has the time %v", got)
	}
	if got := x.packageTime("new"); !got.IsZero() {
		t.Fatalf("a package added by an undated list has the time %v", got)
	}
	if got := x.packageTime("kept"); !got.Equal(x.day(-2)) {
		t.Fatalf("an untouched package lost its time: %v", got)
	}
	x.wantTimes("undated addition", software.ChannelSBOMUpload, x.day(-2), x.day(-2))

	// It removes packages: applied, but the file has no proof any more. The
	// known time stays, so an older list is still refused.
	x.write(list{names: []string{"app"}})
	x.wantNames("undated replacement", "app")
	x.wantTimes("undated replacement", software.ChannelSBOMUpload, x.day(-2), noTime)
	if res := x.write(list{at: x.day(-4), complete: true, names: []string{"old"}}); res.OlderLists != 1 {
		t.Fatalf("a list older than the known time was taken: %+v", res)
	}
	x.wantNames("older list after an undated one", "app")
}

// A list that only adds (an older pipeline run again, a findings import) does
// not describe the file: it moves no time, and an older one adds nothing.
func TestPackageListTimes_AdditionsMoveNoTime_DB(t *testing.T) {
	x := newListFixture(t)
	x.write(list{at: x.day(-5), complete: true, names: []string{"app"}})
	x.write(list{at: x.day(-1), complete: true, addOnly: true, names: []string{"extra"}})
	x.wantNames("dated addition", "app", "extra")
	x.wantTimes("dated addition", software.ChannelSBOMUpload, x.day(-5), x.day(-5))
	if res := x.write(list{at: x.day(-9), addOnly: true, names: []string{"old"}}); res.OlderLists != 1 {
		t.Fatalf("an older addition was taken: %+v", res)
	}
	// The next list of the file is dated before the addition: taken, and
	// what the addition saw later stays.
	if res := x.write(list{at: x.day(-3), complete: true, names: []string{"app"}}); res.OlderLists != 0 {
		t.Fatalf("an addition made a newer list old: %+v", res)
	}
	x.wantNames("list between", "app", "extra")
}

func TestPackageListTimes_CompleteIsTheOnlyProof_DB(t *testing.T) {
	x := newListFixture(t)
	x.write(list{at: x.day(-5), complete: true, names: []string{"app", "old"}})
	x.write(list{at: x.day(-1), names: []string{"app", "old"}})
	x.wantTimes("a newer list that does not say it is complete", software.ChannelSBOMUpload, x.day(-1), x.day(-5))
	x.write(list{at: x.day(-3), complete: true, names: []string{"app"}})
	x.wantNames("a skipped complete list", "app", "old")
	x.wantTimes("a skipped complete list", software.ChannelSBOMUpload, x.day(-1), x.day(-5))
	// A complete list without a time proves nothing either.
	x.write(list{complete: true, names: []string{"app", "old"}})
	x.wantTimes("complete without a time", software.ChannelSBOMUpload, x.day(-1), x.day(-5))
}

// When a list removes a package, no newer claim of another source may look
// like the proof of it.
func TestPackageListTimes_RemovalWithdrawsForeignProof_DB(t *testing.T) {
	for _, dated := range []bool{false, true} {
		x := newListFixture(t)
		step := fmt.Sprintf("removal by an older list (dated: %v)", dated)
		// The sensor lists the package; the undated upload takes the row over.
		x.write(list{channel: software.ChannelSensor, at: x.day(-1), complete: true, names: []string{"app", "old"}})
		x.write(list{names: []string{"app", "old"}})
		by := list{names: []string{"app"}}
		if dated {
			by.at, by.complete = x.day(-3), true
		}
		x.write(by)
		x.wantNames(step, "app")
		x.wantTimes(step, software.ChannelSensor, x.day(-1), noTime)
	}
	x := newListFixture(t)
	x.write(list{channel: software.ChannelSensor, at: x.day(-4), complete: true, names: []string{"app", "old"}})
	x.write(list{at: x.day(-2), complete: true, names: []string{"app", "old"}})
	x.write(list{at: x.day(-1), complete: true, names: []string{"app"}})
	x.wantTimes("a newer dated removal", software.ChannelSBOMUpload, x.day(-1), x.day(-1))
	x.wantTimes("the other source's older proof", software.ChannelSensor, x.day(-4), x.day(-4))
}

// A list that is not complete leaves out a package that a complete one named:
// the package goes, and no complete time may look like the proof of it.
func TestPackageListTimes_IncompleteRemovalLeavesNoProof_DB(t *testing.T) {
	const upload, sensor, ci = software.ChannelSBOMUpload, software.ChannelSensor, software.ChannelCI
	both, app := []string{"app", "old"}, []string{"app"}
	type proof struct {
		channel            string
		observed, complete int // days; none: no complete time
	}
	const none = 1
	for name, c := range map[string]struct {
		lists []func(x *listFixture) list
		want  []proof
	}{
		"one source": {[]func(x *listFixture) list{
			func(x *listFixture) list { return list{at: x.day(-5), complete: true, names: both} },
			func(x *listFixture) list { return list{at: x.day(-1), names: app} },
		}, []proof{{upload, -1, none}}},
		"one source, the same time": {[]func(x *listFixture) list{
			func(x *listFixture) list { return list{at: x.day(-1), complete: true, names: both} },
			func(x *listFixture) list { return list{at: x.day(-1), names: app} },
		}, []proof{{upload, -1, none}}},
		"another source was complete": {[]func(x *listFixture) list{
			func(x *listFixture) list { return list{channel: sensor, at: x.day(-5), complete: true, names: both} },
			func(x *listFixture) list { return list{at: x.day(-3), names: both} },
			func(x *listFixture) list { return list{at: x.day(-1), names: app} },
		}, []proof{{sensor, -5, none}, {upload, -1, none}}},
		"the complete list of another source arrives last": {[]func(x *listFixture) list{
			func(x *listFixture) list { return list{at: x.day(-3), names: both} },
			func(x *listFixture) list { return list{at: x.day(-1), names: app} },
			func(x *listFixture) list { return list{channel: sensor, at: x.day(-5), complete: true, names: app} },
		}, []proof{{upload, -1, none}, {sensor, -5, none}}},
		"the removing list is complete but no proof": {[]func(x *listFixture) list{
			func(x *listFixture) list { return list{channel: sensor, at: x.day(-5), complete: true, names: both} },
			func(x *listFixture) list { return list{at: x.day(-4), names: both} },
			func(x *listFixture) list { return list{channel: ci, partial: true, at: x.day(-1), names: app} },
			func(x *listFixture) list { return list{at: x.day(-2), complete: true, names: app} },
		}, []proof{{sensor, -5, none}, {upload, -2, none}, {ci, -1, none}}},
	} {
		x := newListFixture(t)
		for _, l := range c.lists {
			x.write(l(x))
		}
		x.wantNames(name, "app")
		for _, p := range c.want {
			complete := noTime
			if p.complete != none {
				complete = x.day(p.complete)
			}
			x.wantTimes(name, p.channel, x.day(p.observed), complete)
		}
		x.write(list{channel: sensor, at: x.now, complete: true, names: app})
		x.wantTimes(name+": the next complete list", sensor, x.now, x.now)
	}
}

// A partial list removes only what its own source listed, and proves nothing.
func TestPackageListTimes_PartialList_DB(t *testing.T) {
	x := newListFixture(t)
	x.write(list{channel: software.ChannelSensor, at: x.day(-5), complete: true, names: []string{"app", "old"}})
	x.write(list{channel: software.ChannelCI, partial: true, at: x.day(-3), names: []string{"old", "vuln"}})
	x.write(list{channel: software.ChannelCI, partial: true, at: x.day(-1), complete: true, names: []string{"app"}})
	x.wantNames("trimmed list", "app", "old")
	x.wantTimes("trimmed list", software.ChannelCI, x.day(-1), noTime)
	x.wantTimes("the full list", software.ChannelSensor, x.day(-5), noTime) // "vuln" was seen after it
}

// A scan setting can leave development packages out: the removal of one is no
// proof that it is gone.
func TestPackageListTimes_DevelopmentPackagesAreNoProof_DB(t *testing.T) {
	x := newListFixture(t)
	s := x.snapshot(x.asset, list{channel: software.ChannelSensor, at: x.day(-2), complete: true, names: []string{"app", "tool"}})
	s.Packages[1].Scope = software.ScopeDevelopment
	if _, err := x.w.WritePackages(context.Background(), x.tenant, s); err != nil {
		t.Fatal(err)
	}
	x.write(list{channel: software.ChannelSensor, at: x.day(-1), complete: true, names: []string{"app"}})
	x.wantNames("scan without development packages", "app")
	x.wantTimes("scan without development packages", software.ChannelSensor, x.day(-1), noTime)
}

// Two lists of the same files at the same time: the newer one wins in any
// order, and neither fails.
func TestPackageListTimes_ParallelLists_DB(t *testing.T) {
	x := newListFixture(t)
	for round := range 12 {
		x.asset = seedTestAsset(context.Background(), t, x.db, x.tenant)
		older := x.snapshot(x.asset, list{at: x.day(-2), complete: true, names: []string{"app", "old"}})
		newer := x.snapshot(x.asset, list{at: x.day(-1), complete: true, names: []string{"app", "new"}})
		for f := range 4 {
			n := x.node("part", fmt.Sprintf("f%d/%s", f, lockfile))
			older.Packages, newer.Packages = append(older.Packages, n), append(newer.Packages, n)
		}
		slices.Reverse(newer.Packages)
		both := []software.PackageSnapshot{older, newer}
		if round%2 == 1 {
			slices.Reverse(both)
		}
		start := make(chan struct{})
		errs := make([]error, len(both))
		var wg sync.WaitGroup
		for i, s := range both {
			wg.Go(func() {
				<-start
				_, errs[i] = x.w.WritePackages(context.Background(), x.tenant, s)
			})
		}
		close(start)
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		x.wantNames(fmt.Sprintf("round %d", round), "app", "new")
		x.wantTimes(fmt.Sprintf("round %d", round), software.ChannelSBOMUpload, x.day(-1), x.day(-1))
	}
}

// A large list is one step: all of it or nothing.
func TestPackageListTimes_LargeListIsOneStep_DB(t *testing.T) {
	x := newListFixture(t)
	x.write(list{at: x.day(-3), complete: true, names: []string{"app", "old"}})
	big := list{at: x.day(-1), complete: true, names: []string{"app"}}
	for i := range 6000 {
		big.names = append(big.names, fmt.Sprintf("p%05d", i))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if _, err := x.w.WritePackages(ctx, x.tenant, x.snapshot(x.asset, big)); err == nil {
		t.Fatal("the import was not cut off: the test proves nothing")
	}
	x.wantNames("an import that was cut off", "app", "old")
	x.wantTimes("an import that was cut off", software.ChannelSBOMUpload, x.day(-3), x.day(-3))
	if res := x.write(big); res.Links != 6001 || res.Removed != 1 {
		t.Fatalf("large list = %+v, want 6001 links and 1 removed", res)
	}
	if n := len(x.names(x.asset, lockfile)); n != 6001 {
		t.Fatalf("%d packages, want 6001", n)
	}
}

// Another organization's lists decide nothing here, and its assets take none
// of ours.
func TestPackageListTimes_OrganizationsAreApart_DB(t *testing.T) {
	x := newListFixture(t)
	ctx := context.Background()
	other := seedTestTenant(ctx, t, x.db)
	theirs := seedTestAsset(ctx, t, x.db, other)
	if _, err := x.w.WritePackages(ctx, other, x.snapshot(theirs, list{at: x.now, complete: true, names: []string{"app"}})); err != nil {
		t.Fatal(err)
	}
	if res := x.write(list{at: x.day(-9), names: []string{"app", "old"}}); res.OlderLists != 0 || res.Links != 2 {
		t.Fatalf("another organization's list decided: %+v", res)
	}
	if _, err := x.w.WritePackages(ctx, x.tenant, x.snapshot(theirs, list{at: x.now, names: []string{"old"}})); err == nil {
		t.Fatal("a list for another organization's asset was stored")
	}
	var n int
	if err := x.db.QueryRowContext(ctx, `SELECT count(*) FROM asset_package_lists WHERE tenant_id = $1 AND asset_id = $2`,
		x.tenant.String(), theirs.String()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d list rows of ours on their asset, %v", n, err)
	}
}

func TestPackageListTimes_Merge_DB(t *testing.T) {
	x := newListFixture(t)
	other := seedTestAsset(context.Background(), t, x.db, x.tenant)
	// Only on the merged asset: moves.
	x.writeTo(other, list{channel: software.ChannelSensor, at: x.day(-3), complete: true, names: []string{"extra"}})
	// Same source and file on both: the newest time stays.
	x.write(list{at: x.day(-5), complete: true, names: []string{"app", "old"}})
	x.writeTo(other, list{at: x.day(-9), complete: true, names: []string{"app"}})
	x.writeTo(other, list{at: x.day(-1), names: []string{"app", "new"}})
	if err := mergeInTx(t, x.db, x.tenant, x.asset, other); err != nil {
		t.Fatal(err)
	}
	x.wantNames("merged", "app", "extra", "new", "old")
	x.wantTimes("merged", software.ChannelSBOMUpload, x.day(-1), noTime)
	x.wantTimes("moved", software.ChannelSensor, x.day(-3), noTime)
	if _, _, ok := x.times(other, software.ChannelSBOMUpload); ok {
		t.Fatal("the merged asset still has a list")
	}
}

// A known time beats none, whichever asset has it.
func TestPackageListTimes_MergeKnownBeatsNone_DB(t *testing.T) {
	for _, keepDated := range []bool{true, false} {
		x := newListFixture(t)
		other := seedTestAsset(context.Background(), t, x.db, x.tenant)
		dated, undated := x.asset, other
		if !keepDated {
			dated, undated = other, x.asset
		}
		x.writeTo(dated, list{at: x.day(-2), complete: true, names: []string{"app"}})
		x.writeTo(undated, list{names: []string{"app"}})
		if err := mergeInTx(t, x.db, x.tenant, x.asset, other); err != nil {
			t.Fatal(err)
		}
		x.wantTimes(fmt.Sprintf("kept asset dated: %v", keepDated), software.ChannelSBOMUpload, x.day(-2), noTime)
	}
}

// One asset lost a package after the other's complete list: neither asset's
// complete time may look like the proof after the merge.
func TestPackageListTimes_MergeLeavesNoProof_DB(t *testing.T) {
	x := newListFixture(t)
	other := seedTestAsset(context.Background(), t, x.db, x.tenant)
	x.write(list{at: x.day(-3), names: []string{"app", "old"}})
	x.write(list{at: x.day(-2), names: []string{"app"}})
	x.write(list{channel: software.ChannelSensor, at: x.day(-1), complete: true, names: []string{"app"}})
	x.writeTo(other, list{at: x.day(-5), complete: true, names: []string{"app"}})
	if err := mergeInTx(t, x.db, x.tenant, x.asset, other); err != nil {
		t.Fatal(err)
	}
	x.wantNames("merged", "app")
	x.wantTimes("the merged asset's list", software.ChannelSBOMUpload, x.day(-2), noTime)
	x.wantTimes("the kept asset's list", software.ChannelSensor, x.day(-1), noTime)
	x.write(list{at: x.now, complete: true, names: []string{"app"}})
	x.wantTimes("the next complete list", software.ChannelSBOMUpload, x.now, x.now)
}

// An import that arrives while its asset is merged waits for the merge, whose
// first step locks the assets, and does not hold what the merge needs.
func TestPackageListTimes_MergeDuringImport_DB(t *testing.T) {
	ctx := context.Background()
	for _, intoKept := range []bool{true, false} {
		x := newListFixture(t)
		other := seedTestAsset(ctx, t, x.db, x.tenant)
		x.write(list{at: x.day(-3), complete: true, names: []string{"app"}})
		x.writeTo(other, list{at: x.day(-3), complete: true, names: []string{"app"}})
		target := other
		if intoKept {
			target = x.asset
		}
		tx, err := x.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `SELECT 1 FROM assets WHERE tenant_id = $1 AND id IN ($2, $3) ORDER BY id FOR UPDATE`,
			x.tenant.String(), x.asset.String(), other.String()); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := x.w.WritePackages(ctx, x.tenant, x.snapshot(target, list{at: x.day(-1), names: []string{"app", "new"}}))
			done <- err
		}()
		waitForBlocked(t, x.db, tx)
		if err := mergeAssetReferences(ctx, tx, x.tenant.String(), shared.NewID().String(), x.asset.String(), []string{other.String()}); err != nil {
			t.Fatalf("merge during an import (into the kept asset: %v): %v", intoKept, err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM assets WHERE tenant_id = $1 AND id = $2`, x.tenant.String(), other.String()); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		err = <-done
		if intoKept {
			if err != nil {
				t.Fatalf("import into the kept asset: %v", err)
			}
			x.wantNames("import after the merge", "app", "new")
		} else if err == nil || strings.Contains(err.Error(), "deadlock") {
			t.Fatalf("import into the merged asset = %v, want a refusal because it is gone", err)
		}
	}
}

// Merges and imports of the same assets at the same time end without a deadlock.
func TestPackageListTimes_MergesAndImportsInParallel_DB(t *testing.T) {
	ctx := context.Background()
	x := newListFixture(t)
	for round := range 20 {
		x.asset = seedTestAsset(ctx, t, x.db, x.tenant)
		other := seedTestAsset(ctx, t, x.db, x.tenant)
		x.write(list{at: x.day(-3), names: []string{"app"}})
		x.writeTo(other, list{at: x.day(-3), names: []string{"app"}})
		start := make(chan struct{})
		var wg sync.WaitGroup
		var kept, gone, merge error
		wg.Go(func() {
			<-start
			_, kept = x.w.WritePackages(ctx, x.tenant, x.snapshot(x.asset, list{at: x.day(-1), names: []string{"app", fmt.Sprintf("a%d", round)}}))
		})
		wg.Go(func() {
			<-start
			_, gone = x.w.WritePackages(ctx, x.tenant, x.snapshot(other, list{at: x.day(-1), names: []string{"app", fmt.Sprintf("b%d", round)}}))
		})
		wg.Go(func() {
			<-start
			time.Sleep(time.Duration(round) * time.Millisecond)
			merge = mergeInTx(t, x.db, x.tenant, x.asset, other)
		})
		close(start)
		wg.Wait()
		if kept != nil || merge != nil || (gone != nil && strings.Contains(gone.Error(), "deadlock")) {
			t.Fatalf("round %d: kept %v, merged %v, merge %v", round, kept, gone, merge)
		}
	}
}

// waitForBlocked returns once another session waits for the transaction.
func waitForBlocked(t *testing.T, db *sql.DB, tx *sql.Tx) {
	t.Helper()
	ctx := context.Background()
	var pid int
	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	for range 200 {
		var blocked bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("the import never waited for the merge: the test proves nothing")
}

func TestPackageListTimes_DeleteAndRestore_DB(t *testing.T) {
	x := newListFixture(t)
	ctx := context.Background()
	repo := NewAssetRepository(&DB{DB: x.db})
	x.write(list{at: x.day(-3), complete: true, names: []string{"app", "old"}})
	x.write(list{at: x.day(-1), names: []string{"app", "old"}})
	if err := repo.Delete(ctx, x.tenant, x.asset, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := x.times(x.asset, software.ChannelSBOMUpload); ok {
		t.Fatal("a deleted asset still has a list")
	}
	if _, err := repo.Restore(ctx, x.tenant, x.asset); err != nil {
		t.Fatal(err)
	}
	x.wantNames("restored", "app", "old")
	x.wantTimes("restored", software.ChannelSBOMUpload, x.day(-1), x.day(-3))
	if got := x.packageTime("old"); !got.Equal(x.day(-1)) {
		t.Fatalf("time of a restored package = %v", got)
	}
}

// A package that cannot come back (its catalog entry is gone) leaves a hole:
// the restored list proves nothing.
func TestPackageListTimes_RestoreWithAHoleIsNoProof_DB(t *testing.T) {
	x := newListFixture(t)
	ctx := context.Background()
	repo := NewAssetRepository(&DB{DB: x.db})
	x.write(list{at: x.day(-3), complete: true, names: []string{"app", "old"}})
	if err := repo.Delete(ctx, x.tenant, x.asset, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := x.db.ExecContext(ctx, `UPDATE asset_deleted_links SET row_data = jsonb_set(row_data, '{software_version_id}', to_jsonb($3::text))
		WHERE ctid = (SELECT ctid FROM asset_deleted_links WHERE tenant_id = $1 AND asset_id = $2 AND kind = 'asset_software' LIMIT 1)`,
		x.tenant.String(), x.asset.String(), shared.NewID().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Restore(ctx, x.tenant, x.asset); err != nil {
		t.Fatal(err)
	}
	if got := x.names(x.asset, lockfile); len(got) != 1 {
		t.Fatalf("packages = %v, want the one that can come back", got)
	}
	x.wantTimes("restored with a hole", software.ChannelSBOMUpload, x.day(-3), noTime)
}

// The preview says exactly what the write then leaves out, and stores nothing.
func TestPackageListTimes_Preview_DB(t *testing.T) {
	x := newListFixture(t)
	repo := NewComponentRepository(&DB{DB: x.db})
	preview := func(tenant shared.ID, s software.PackageSnapshot) software.OlderPackageLists {
		t.Helper()
		got, err := repo.PreviewPackageLists(context.Background(), tenant, s)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	older := x.snapshot(x.asset, list{at: x.day(-5), names: []string{"app", "old"}})
	if got := preview(x.tenant, older); got.OlderLists != 0 {
		t.Fatalf("no list known: %+v", got)
	}
	if _, _, ok := x.times(x.asset, software.ChannelSBOMUpload); ok {
		t.Fatal("the preview stored a list")
	}
	x.write(list{at: x.day(-1), names: []string{"app", "new"}})
	older.Packages = append(older.Packages, x.node("elsewhere", "other.lock"))
	got := preview(x.tenant, older)
	if got.OlderLists != 1 || got.OlderPackages != 2 || got.KnownListAt == nil || !got.KnownListAt.Equal(x.day(-1)) {
		t.Fatalf("older list: %+v", got)
	}
	if other := preview(shared.NewID(), older); other.OlderLists != 0 {
		t.Fatalf("another organization reads the lists of this one: %+v", other)
	}
	for name, l := range map[string]list{
		"the same time":  {at: x.day(-1), names: []string{"app"}},
		"no time":        {names: []string{"app"}},
		"another source": {at: x.day(-5), channel: software.ChannelSensor, names: []string{"app"}},
	} {
		if p := preview(x.tenant, x.snapshot(x.asset, l)); p.OlderLists != 0 {
			t.Fatalf("%s: %+v", name, p)
		}
	}
	res, err := x.w.WritePackages(context.Background(), x.tenant, older)
	if err != nil || res.OlderLists != got.OlderLists || res.OlderPackages != got.OlderPackages || !res.KnownListAt.Equal(*got.KnownListAt) {
		t.Fatalf("written %+v (%v), previewed %+v", res.OlderPackageLists, err, got)
	}
}
