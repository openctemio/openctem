package pagemon

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/contentrule"
	"github.com/openctemio/openctem/server/pkg/domain/pagemon"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// scanStore is the part of Store recording a fetch uses; every watch belongs
// to tenant.
type scanStore struct {
	Store
	tenant  shared.ID
	watches map[string]pagemon.Watch
	prev    *pagemon.Snapshot
	saved   []pagemon.FetchOutcome
}

func (f *scanStore) EnabledWatchesByURL(_ context.Context, tenantID shared.ID, _ []string) (map[string]pagemon.Watch, error) {
	if tenantID != f.tenant {
		return map[string]pagemon.Watch{}, nil
	}
	return f.watches, nil
}

func (f *scanStore) LatestSnapshot(context.Context, shared.ID, shared.ID) (*pagemon.Snapshot, error) {
	return f.prev, nil
}

func (f *scanStore) SaveFetch(_ context.Context, _ shared.ID, o pagemon.FetchOutcome) error {
	f.saved = append(f.saved, o)
	if o.Snapshot != nil {
		f.prev = o.Snapshot
	}
	return nil
}

func (f *scanStore) ListChildren(context.Context, shared.ID, shared.ID) ([]pagemon.Watch, error) {
	return nil, nil
}

type scanCall struct {
	tenant, asset shared.ID
	doc           contentrule.Document
}

type fakeScanner struct {
	calls []scanCall
	err   error
}

func (f *fakeScanner) ScanDocument(_ context.Context, tenantID, assetID shared.ID, doc contentrule.Document) (contentrule.Result, error) {
	f.calls = append(f.calls, scanCall{tenantID, assetID, doc})
	return contentrule.Result{}, f.err
}

func scanItem(u string, status int, body string) pagemon.Item {
	return pagemon.Item{Raw: []any{map[string]any{
		"url": u, "final_url": u + "?from=redirect", "status_code": float64(status), "content_type": "text/html", "body": body,
	}}}
}

func scanFixture() (*Service, *scanStore, *fakeScanner, pagemon.Watch) {
	w := pagemon.Watch{ID: shared.NewID(), AssetID: shared.NewID(), URL: "https://shop.example.test/", Mode: pagemon.ModeJS, Source: pagemon.SourceManual}
	st := &scanStore{tenant: shared.NewID(), watches: map[string]pagemon.Watch{w.URL: w}}
	sc := &fakeScanner{}
	s := NewService(st, nil, nil)
	s.SetContentScanner(sc)
	return s, st, sc, w
}

// Every kept fetch of a watched URL is scanned with its raw body, also when
// the content did not change (a rule added since must find it).
func TestRecordReport_ScansEveryKeptFetch(t *testing.T) {
	s, st, sc, w := scanFixture()
	body := "<html><body><script>var a = 1</script></body></html>"
	for range 2 {
		if taken, _ := s.RecordReport(context.Background(), st.tenant, "httpx", []pagemon.Item{scanItem(w.URL, 200, body)}); taken != 1 {
			t.Fatal("not taken")
		}
	}
	if len(sc.calls) != 2 {
		t.Fatalf("%d scans, want 2", len(sc.calls))
	}
	c := sc.calls[1]
	if c.tenant != st.tenant || c.asset != w.AssetID || c.doc.URL != w.URL || c.doc.FinalURL != w.URL+"?from=redirect" || string(c.doc.Body) != body {
		t.Errorf("scan call: %+v", c)
	}
}

// Nothing is scanned for a failed fetch, a URL nobody watches, or a report of
// another organization.
func TestRecordReport_ScansOnlyWatchedFetches(t *testing.T) {
	s, st, sc, w := scanFixture()
	ctx := context.Background()
	s.RecordReport(ctx, st.tenant, "httpx", []pagemon.Item{scanItem(w.URL, 500, "boom")})
	s.RecordReport(ctx, st.tenant, "httpx", []pagemon.Item{scanItem("https://other.example.test/", 200, "x")})
	s.RecordReport(ctx, shared.NewID(), "httpx", []pagemon.Item{scanItem(w.URL, 200, "x")})
	if len(sc.calls) != 0 {
		t.Fatalf("scanned: %+v", sc.calls)
	}
}

// A scan that fails never fails the recording.
func TestRecordReport_ScanErrorKeepsTheFetch(t *testing.T) {
	s, st, sc, w := scanFixture()
	sc.err = errors.New("rules unreadable")
	taken, skipped := s.RecordReport(context.Background(), st.tenant, "httpx", []pagemon.Item{scanItem(w.URL, 200, "<html>x</html>")})
	if len(sc.calls) != 1 || taken != 1 || skipped != 0 || len(st.saved) != 1 {
		t.Fatalf("scans %d, taken %d, skipped %d, saved %d", len(sc.calls), taken, skipped, len(st.saved))
	}
}
