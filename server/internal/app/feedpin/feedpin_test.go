package feedpin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/openctemio/contract/transfer"
	"github.com/prometheus/client_golang/prometheus"
)

func envelopeOf(t *testing.T, payload string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"payloadType": "x", "payload": []byte(payload), "signatures": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPointerSequence(t *testing.T) {
	if seq, err := PointerSequence(envelopeOf(t, `{"schema":"s","sequence":242,"feed":"vulnfeed"}`)); err != nil || seq != 242 {
		t.Fatalf("got %d %v", seq, err)
	}
	for name, raw := range map[string][]byte{
		"not json":         []byte("<html>"),
		"payload not json": envelopeOf(t, "nope"),
		"no sequence":      envelopeOf(t, `{"feed":"vulnfeed"}`),
		"zero":             envelopeOf(t, `{"sequence":0}`),
		"negative":         envelopeOf(t, `{"sequence":-1}`),
		"string":           envelopeOf(t, `{"sequence":"../../x"}`),
		"too large":        append(envelopeOf(t, `{"sequence":1}`), make([]byte, MaxPointerBytes)...),
	} {
		if _, err := PointerSequence(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if Tag(242) != "v1-242" {
		t.Fatal(Tag(242))
	}
}

func TestReleaseURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://example.com/o/r/releases/latest/download":  "https://example.com/o/r/releases/download/v1-9",
		"https://example.com/o/r/releases/latest/download/": "https://example.com/o/r/releases/download/v1-9",
		"https://example.com/latest/download":               "https://example.com/download/v1-9",
		"https://mirror.example.com/feed":                   "",
		"https://example.com/latest/download/x":             "",
	} {
		got, ok := ReleaseURL(in, "v1-9")
		if got != want || ok != (want != "") {
			t.Errorf("%s: %q %v, want %q", in, got, ok, want)
		}
	}
	// A tag never leaves the release path.
	if got, _ := ReleaseURL("https://example.com/latest/download", "../x?y#z"); got != "https://example.com/download/..%2Fx%3Fy%23z" {
		t.Fatalf("escaped: %s", got)
	}
}

func TestOrigins(t *testing.T) {
	in := []transfer.Origin{
		{URL: "https://example.com/r/latest/download"},
		{URL: "https://mirror.example.com/feed"},
		{URL: "https://example.net/m/latest/download", Name: "m"},
		{Dir: "/srv/feed", Name: "local"},
	}
	got, ok := Origins(in, "v1-5")
	want := []transfer.Origin{
		{URL: "https://example.com/r/download/v1-5"},
		{URL: "https://example.com/r/latest/download"},
		{URL: "https://mirror.example.com/feed"},
		{URL: "https://example.net/m/download/v1-5", Name: "m@v1-5"},
		{URL: "https://example.net/m/latest/download", Name: "m"},
		{Dir: "/srv/feed", Name: "local"},
	}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	if _, ok := Origins([]transfer.Origin{{URL: "https://mirror.example.com/feed"}, {Dir: "/srv/feed"}}, "v1-5"); ok {
		t.Fatal("pinned without a latest origin")
	}
}

// The revalidation copies live where DropConditionalCache removes them
// (guards a change of the transfer module's cache layout), and the blobs
// stay.
func TestDropConditionalCache(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte("pointer"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	f, err := transfer.New(transfer.Config{Origins: []transfer.Origin{{URL: srv.URL}}, Client: srv.Client(), CacheDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Small(context.Background(), "latest.v2.dsse.json", 1024); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "blobs", "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := countFiles(t, dir); n < 2 {
		t.Fatalf("no revalidation copy was kept (%d files)", n)
	}
	if err := DropConditionalCache(dir); err != nil {
		t.Fatal(err)
	}
	if n := countFiles(t, dir); n != 1 {
		t.Fatalf("%d files left, want only the blob", n)
	}
	if err := DropConditionalCache(""); err != nil {
		t.Fatal(err)
	}
}

func countFiles(t *testing.T, dir string) int {
	t.Helper()
	n := 0
	err := filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestMeter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("abc")) }))
	defer srv.Close()
	newF := func() *transfer.Fetcher {
		f, err := transfer.New(transfer.Config{Origins: []transfer.Origin{{URL: srv.URL}}, Client: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	var m Meter
	a, b := newF(), newF()
	m.Track(a)
	untrack := m.Track(b)
	for _, f := range []*transfer.Fetcher{a, b, b} {
		if _, err := f.Small(context.Background(), "x", 10); err != nil {
			t.Fatal(err)
		}
	}
	if s := m.Stats(); s.Fetched != 3 || s.Bytes != 9 {
		t.Fatalf("%+v", s)
	}
	untrack()
	untrack()
	if _, err := b.Small(context.Background(), "x", 10); err != nil {
		t.Fatal(err)
	}
	if s := m.Stats(); s.Fetched != 3 {
		t.Fatalf("after untrack %+v", s)
	}
}

// The meter exposes the same metric names and help texts as the transfer
// module's own registration.
func TestMeterRegisterMatchesTransfer(t *testing.T) {
	f, err := transfer.New(transfer.Config{Origins: []transfer.Origin{{Dir: t.TempDir()}}})
	if err != nil {
		t.Fatal(err)
	}
	describe := func(reg *prometheus.Registry) []string {
		mfs, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		out := make([]string, 0, len(mfs))
		for _, mf := range mfs {
			out = append(out, mf.GetName()+"|"+mf.GetHelp()+"|"+mf.GetType().String())
		}
		sort.Strings(out)
		return out
	}
	theirs, ours := prometheus.NewRegistry(), prometheus.NewRegistry()
	if err := f.Register(theirs, "openctem", "vulnfeed"); err != nil {
		t.Fatal(err)
	}
	var m Meter
	if err := m.Register(ours, "openctem", "vulnfeed"); err != nil {
		t.Fatal(err)
	}
	a, b := describe(theirs), describe(ours)
	if !reflect.DeepEqual(a, b) || len(a) == 0 {
		t.Fatalf("metrics differ:\n%s\n%s", strings.Join(a, "\n"), strings.Join(b, "\n"))
	}
}
