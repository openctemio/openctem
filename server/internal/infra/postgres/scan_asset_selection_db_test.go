package postgres

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/assetselection"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

const (
	prodSelection = `{"v":1,"filter":{"field":"tag","op":"in","value":["env:prod"]}}`
	labSelection  = `{"v":1,"filter":{"field":"tag","op":"in","value":["lab"]}}`
)

func selectionOf(t *testing.T, raw string) *assetselection.Selection {
	t.Helper()
	s, err := assetlist.ParseSelection([]byte(raw), assetselection.PurposeScan)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func digestOf(s *assetselection.Selection) string {
	if s == nil {
		return "none"
	}
	return s.Digest()
}

type selectionScans struct {
	t      *testing.T
	ctx    context.Context
	db     *sql.DB
	repo   *ScanRepository
	tenant shared.ID
}

func newSelectionScans(t *testing.T) *selectionScans {
	t.Helper()
	ctx, db := context.Background(), openScanDB(t)
	return &selectionScans{t: t, ctx: ctx, db: db, repo: NewScanRepository(&DB{DB: db}), tenant: seedScanTriggerTenant(ctx, t, db)}
}

func (h *selectionScans) build(name string, sel *assetselection.Selection, targets ...string) *scan.Scan {
	h.t.Helper()
	sc, err := scan.NewScan(h.tenant, name, shared.ID{}, scan.ScanTypeSingle)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := sc.SetSingleScanner("nuclei", nil, 1); err != nil {
		h.t.Fatal(err)
	}
	sc.SetTargets(targets)
	sc.SetAssetSelection(sel)
	h.t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM scans WHERE id = $1`, sc.ID.String())
	})
	return sc
}

func (h *selectionScans) create(sc *scan.Scan) *scan.Scan {
	h.t.Helper()
	if err := h.repo.Create(h.ctx, sc); err != nil {
		h.t.Fatalf("create %s: %v", sc.Name, err)
	}
	return h.get(sc.ID)
}

func (h *selectionScans) get(id shared.ID) *scan.Scan {
	h.t.Helper()
	sc, err := h.repo.GetByTenantAndID(h.ctx, h.tenant, id)
	if err != nil {
		h.t.Fatal(err)
	}
	return sc
}

// R1, R3: a rule is a target of its own, stored as written, and can be
// changed and removed; a scan needs one of the three.
func TestScanAssetSelection_Stored_DB(t *testing.T) {
	h := newSelectionScans(t)
	prod, lab := selectionOf(t, prodSelection), selectionOf(t, labSelection)

	sc := h.create(h.build("by rule only", prod))
	if digestOf(sc.AssetSelection) != prod.Digest() || sc.AssetSelectionEmptySince != nil || sc.SettingsUnreadable != "" {
		t.Fatalf("read back: %s %v %q", digestOf(sc.AssetSelection), sc.AssetSelectionEmptySince, sc.SettingsUnreadable)
	}
	res, err := h.repo.List(h.ctx, scan.Filter{TenantID: &h.tenant}, pagination.New(1, 50))
	if err != nil || len(res.Data) != 1 || digestOf(res.Data[0].AssetSelection) != prod.Digest() {
		t.Fatalf("list: %v, %d scans", err, len(res.Data))
	}
	sc.SetAssetSelection(lab)
	if err := h.repo.Update(h.ctx, sc); err != nil {
		t.Fatal(err)
	}
	if got := h.get(sc.ID); digestOf(got.AssetSelection) != lab.Digest() {
		t.Fatalf("after the change: %s", digestOf(got.AssetSelection))
	}
	sc.SetTargets([]string{"example.com"})
	sc.SetAssetSelection(nil)
	if err := h.repo.Update(h.ctx, sc); err != nil {
		t.Fatal(err)
	}
	if got := h.get(sc.ID); got.AssetSelection != nil {
		t.Fatalf("after the removal: %s", digestOf(got.AssetSelection))
	}
	// Only a JSON object of a bounded size is stored.
	for _, bad := range []string{`[]`, `"x"`, `{"v":1,"pad":"` + strings.Repeat("x", 70000) + `"}`} {
		if _, err := h.db.ExecContext(h.ctx, `UPDATE scans SET asset_selection = $2 WHERE id = $1`, sc.ID.String(), bad); err == nil {
			t.Fatalf("stored %.20s", bad)
		}
	}
}

// R1: the rule alone satisfies the scan's own check too.
func TestScanAssetSelection_IsATarget(t *testing.T) {
	sc, err := scan.NewScan(shared.NewID(), "by rule", shared.ID{}, scan.ScanTypeSingle)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.SetSingleScanner("nuclei", nil, 1); err != nil {
		t.Fatal(err)
	}
	if sc.Validate() == nil {
		t.Fatal("a scan without any target is valid")
	}
	sc.SetAssetSelection(selectionOf(t, prodSelection))
	if err := sc.Validate(); err != nil {
		t.Fatalf("a scan with a rule: %v", err)
	}
	if clone := sc.Clone("copy"); digestOf(clone.AssetSelection) != sc.AssetSelection.Digest() {
		t.Fatal("a clone lost the rule")
	}
}

// R11: a stored rule this release cannot read is never "no rule": the scan is
// marked, which stops its runs, and saving something else keeps what is stored.
func TestScanAssetSelection_Unreadable_DB(t *testing.T) {
	h := newSelectionScans(t)
	sc := h.create(h.build("future rule", selectionOf(t, prodSelection), "example.com"))
	const future = `{"v": 9, "filter": {"field": "tag", "op": "in", "value": ["env:prod"]}}`
	if _, err := h.db.ExecContext(h.ctx, `UPDATE scans SET asset_selection = $2 WHERE id = $1`, sc.ID.String(), future); err != nil {
		t.Fatal(err)
	}
	got := h.get(sc.ID)
	if got.AssetSelection != nil || !got.SettingUnreadable("asset_selection") {
		t.Fatalf("selection %s, unreadable %q", digestOf(got.AssetSelection), got.SettingsUnreadable)
	}
	got.Name = "renamed"
	if err := h.repo.Update(h.ctx, got); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := h.db.QueryRowContext(h.ctx, `SELECT asset_selection::text FROM scans WHERE id = $1`, sc.ID.String()).Scan(&stored); err != nil || !strings.Contains(stored, `"v": 9`) {
		t.Fatalf("the stored rule was overwritten: %q %v", stored, err)
	}
	// Giving a rule again settles it.
	got.SetAssetSelection(selectionOf(t, labSelection))
	if err := h.repo.Update(h.ctx, got); err != nil {
		t.Fatal(err)
	}
	if again := h.get(sc.ID); again.SettingsUnreadable != "" || again.AssetSelection == nil {
		t.Fatalf("after a new rule: %q %s", again.SettingsUnreadable, digestOf(again.AssetSelection))
	}
}

// R8: "matched nothing since" is the first of the empty runs in a row. A match
// clears it, and so does another rule; other edits do not.
func TestScanAssetSelection_EmptySince_DB(t *testing.T) {
	h := newSelectionScans(t)
	sc := h.create(h.build("empty", selectionOf(t, prodSelection)))
	first := time.Date(2026, 11, 1, 2, 0, 0, 0, time.UTC)
	mark := func(tenant shared.ID, empty bool, at time.Time) {
		t.Helper()
		if err := h.repo.SetSelectionEmpty(h.ctx, tenant, sc.ID, empty, at); err != nil {
			t.Fatal(err)
		}
	}
	since := func() string {
		t.Helper()
		if at := h.get(sc.ID).AssetSelectionEmptySince; at != nil {
			return at.UTC().Format(time.DateOnly)
		}
		return "matches"
	}
	want := func(what, date string) {
		t.Helper()
		if got := since(); got != date {
			t.Fatalf("%s: %s, want %s", what, got, date)
		}
	}
	mark(shared.NewID(), true, first)
	want("another organization's call", "matches")
	mark(h.tenant, true, first)
	mark(h.tenant, true, first.AddDate(0, 1, 0))
	want("two empty runs", "2026-11-01")
	edited := h.get(sc.ID)
	edited.Name = "renamed"
	if err := h.repo.Update(h.ctx, edited); err != nil {
		t.Fatal(err)
	}
	want("after a rename", "2026-11-01")
	mark(h.tenant, false, first.AddDate(0, 2, 0))
	want("a run with a match", "matches")
	mark(h.tenant, true, first.AddDate(0, 3, 0))
	want("empty again", "2027-02-01")
	edited = h.get(sc.ID)
	edited.SetAssetSelection(selectionOf(t, labSelection))
	if err := h.repo.Update(h.ctx, edited); err != nil {
		t.Fatal(err)
	}
	want("after another rule", "matches")
}
