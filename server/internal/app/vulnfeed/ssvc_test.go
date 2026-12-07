package vulnfeed

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/threatintel"
	"github.com/openctemio/openctem/server/pkg/vulnbundle"
)

type fakeSSVC struct {
	asOf    time.Time
	ok      bool
	applied []threatintel.SSVCSnapshot
	err     error
}

func (f *fakeSSVC) Held(context.Context) (time.Time, bool, error) { return f.asOf, f.ok, nil }
func (f *fakeSSVC) Replace(_ context.Context, s threatintel.SSVCSnapshot) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	f.applied = append(f.applied, s)
	f.asOf, f.ok = s.AsOf, true
	return true, nil
}

const (
	ssvcActive = `{"cve":"CVE-2024-10001","exploitation":"active","automatable":"yes","technical_impact":"total","updated":"2024-05-02T10:00:00Z"}`
	ssvcPoC    = `{"cve":"CVE-2024-10002","exploitation":"poc","updated":"2024-05-03T10:00:00Z"}`
)

// ssvcRelease is an intel release whose manifest also names an ssvc stream.
func ssvcRelease(t *testing.T, asOf time.Time, lines ...string) intelRelease {
	t.Helper()
	gz, f, _ := gzFile(lines...)
	f.Name = vulnbundle.IntelFileName("ssvc")
	rel := newIntelRelease(t, 9, rel0(), rel0(), vulnbundle.IntelStream{Name: "ssvc", AsOf: asOf, FetchedAt: rel0(), Version: "ssvc/v1", File: f})
	rel.files[f.Name] = gz
	return rel
}

func ssvcImporter(t *testing.T, rel intelRelease, st *fakeSSVC) (*Importer, *fakeStatus) {
	t.Helper()
	im, fs := intelImporter(t, rel, newFakeIntel())
	im.WithSSVC(st)
	return im, fs
}

func TestSyncIntel_AppliesSSVC(t *testing.T) {
	asOf := rel0()
	rel := ssvcRelease(t, asOf, ssvcActive, ssvcPoC)
	st := &fakeSSVC{}
	im, fs := ssvcImporter(t, rel, st)
	im.syncIntel(context.Background(), rel.files, 9, 0)
	if len(st.applied) != 1 || len(st.applied[0].Entries) != 2 || st.applied[0].Sequence != 9 || !st.applied[0].AsOf.Equal(asOf) {
		t.Fatalf("%+v", st.applied)
	}
	if e := st.applied[0].Entries[0]; e.CVEID != "CVE-2024-10001" || e.Exploitation != "active" {
		t.Fatalf("%+v", e)
	}
	if fs.st.Metadata()["intel_error"] != nil || fs.st.Metadata()["intel_skipped"] != nil {
		t.Fatalf("%v", fs.st.Metadata())
	}
	if fs.st.Metadata()["ssvc_records"] != 2 {
		t.Fatalf("the outcome is noted: %v", fs.st.Metadata())
	}
}

func TestSyncIntel_SSVCNotNewerIsNotDownloaded(t *testing.T) {
	asOf := rel0()
	rel := ssvcRelease(t, asOf, ssvcActive)
	delete(rel.files, vulnbundle.IntelFileName("ssvc")) // a download would fail
	st := &fakeSSVC{asOf: asOf, ok: true}
	im, fs := ssvcImporter(t, rel, st)
	im.syncIntel(context.Background(), rel.files, 9, 0)
	if len(st.applied) != 0 || fs.st.Metadata()["intel_error"] != nil {
		t.Fatalf("%+v %v", st.applied, fs.st.Metadata())
	}
}

// A release from an older collector has no ssvc stream: nothing changes and
// nothing is reported.
func TestSyncIntel_ReleaseWithoutSSVCIsNormal(t *testing.T) {
	rel := newIntelRelease(t, 9, rel0(), rel0())
	st := &fakeSSVC{asOf: rel0().Add(-time.Hour), ok: true}
	im, fs := ssvcImporter(t, rel, st)
	im.syncIntel(context.Background(), rel.files, 9, 0)
	if len(st.applied) != 0 || fs.st.Metadata()["intel_error"] != nil || fs.st.Metadata()["intel_skipped"] != nil {
		t.Fatalf("%+v %v", st.applied, fs.st.Metadata())
	}
}

func TestSyncIntel_SSVCRefusals(t *testing.T) {
	cases := map[string]struct {
		lines []string
		err   error
	}{
		"unknown exploitation value": {[]string{strings.Replace(ssvcActive, `"active"`, `"weaponised"`, 1)}, nil},
		"unsorted":                   {[]string{ssvcPoC, ssvcActive}, nil},
		"truncated":                  {[]string{ssvcActive}, threatintel.ErrSSVCShrunk},
	}
	for name, c := range cases {
		rel := ssvcRelease(t, rel0(), c.lines...)
		st := &fakeSSVC{err: c.err}
		im, fs := ssvcImporter(t, rel, st)
		im.syncIntel(context.Background(), rel.files, 9, 0)
		msg, _ := fs.st.Metadata()["intel_error"].(string)
		if len(st.applied) != 0 || !strings.HasPrefix(msg, "ssvc:") {
			t.Errorf("%s: applied %d, intel_error %q", name, len(st.applied), msg)
		}
	}
}

// The other streams still apply when the ssvc stream is refused.
func TestSyncIntel_SSVCRefusalDoesNotStopTheOthers(t *testing.T) {
	rel := ssvcRelease(t, rel0(), strings.Replace(ssvcActive, `"active"`, `"x"`, 1))
	ap := newFakeIntel()
	im, _ := newTestImporter(t, Config{RootKeyID: rel.rootID, BundleDir: t.TempDir()}, &fakeCorpus{}, nil)
	im.now = func() time.Time { return rel.now }
	im.WithIntel(ap)
	im.WithSSVC(&fakeSSVC{})
	im.syncIntel(context.Background(), rel.files, 9, 0)
	if ap.kev != 2 || ap.epss != 1 {
		t.Fatalf("%d %d", ap.kev, ap.epss)
	}
}

// With no store wired the stream is skipped like any unknown one.
func TestSyncIntel_SSVCWithoutStoreIsSkipped(t *testing.T) {
	rel := ssvcRelease(t, rel0(), ssvcActive)
	im, fs := intelImporter(t, rel, newFakeIntel())
	im.syncIntel(context.Background(), rel.files, 9, 0)
	if fs.st.Metadata()["intel_skipped"] != "ssvc" {
		t.Fatalf("%v", fs.st.Metadata())
	}
}
