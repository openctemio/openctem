package ingest

// What a report states about its package lists.
// Spec: server/docs/specs/package-list-times.md.

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
)

func TestStatedPackageTime(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	job := Binding{Kind: BindingCommand, DispatchedAt: now.Add(-time.Hour)}
	for name, c := range map[string]struct {
		at      time.Time
		channel ctis.Channel
		binding Binding
		want    time.Time
	}{
		"scan of a job":                       {now.Add(-time.Minute), ctis.ChannelScanner, job, now.Add(-time.Minute)},
		"clock behind: not before the job":    {now.Add(-9 * time.Hour), ctis.ChannelScanner, job, job.DispatchedAt},
		"no time is not the time of arrival":  {time.Time{}, ctis.ChannelScanner, job, time.Time{}},
		"in the future":                       {now.Add(time.Hour), ctis.ChannelScanner, job, time.Time{}},
		"old report outside a job":            {now.AddDate(0, 0, -9), ctis.ChannelScanner, Binding{Kind: BindingUnsolicited}, now.AddDate(0, 0, -9)},
		"imported file: the report's is ours": {now, ctis.ChannelManual, TrustedBinding(), time.Time{}},
	} {
		r := &ctis.Report{Metadata: ctis.ReportMetadata{GeneratedAt: c.at, Channel: c.channel}}
		if got := statedPackageTime(r, c.binding, now); !got.Equal(c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if !statedPackageTime(nil, job, now).IsZero() {
		t.Error("no report, no time")
	}
}

func TestCompletePackageLists(t *testing.T) {
	repo := map[shared.ID]inventoryMode{shared.NewID(): inventoryReplace}
	base := func() *ctis.Report {
		return &ctis.Report{Tool: &ctis.Tool{Name: "Trivy"}, Metadata: ctis.ReportMetadata{CoverageType: ctis.CoverageFull}}
	}
	job := Binding{Kind: BindingCommand}
	if !completePackageLists(base(), job, false, nil) {
		t.Fatal("a full scan of a tool that lists everything is complete")
	}
	named := base()
	named.Metadata.Branch = &ctis.BranchInfo{Name: "main"}
	if !completePackageLists(named, job, false, repo) {
		t.Fatal("a repository's full scan of a named branch is complete")
	}
	partial, silent, other, none := base(), base(), base(), base()
	partial.Metadata.CoverageType, silent.Metadata.CoverageType = ctis.CoveragePartial, ""
	other.Tool.Name, none.Tool = "some-scanner", nil
	for name, c := range map[string]struct {
		r     *ctis.Report
		b     Binding
		held  bool
		modes map[shared.ID]inventoryMode
	}{
		"partial coverage":              {r: partial, b: job},
		"coverage not stated":           {r: silent, b: job},
		"another tool":                  {r: other, b: job},
		"no tool":                       {r: none, b: job},
		"something was held back":       {r: base(), b: job, held: true},
		"repository without a branch":   {r: base(), b: job, modes: repo},
		"late result":                   {r: base(), b: Binding{Kind: BindingLate}},
		"another installation's report": {r: base(), b: Binding{Kind: BindingEdge}},
		"CI run":                        {r: base(), b: Binding{Kind: BindingCIRun}},
		"import":                        {r: base(), b: TrustedBinding()},
	} {
		if completePackageLists(c.r, c.b, c.held, c.modes) {
			t.Errorf("%s: complete", name)
		}
	}
}

func TestComponentProcessor_ListTimes(t *testing.T) {
	asset, at := shared.NewID(), time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	report := &ctis.Report{Assets: []ctis.Asset{{ID: "r", Value: "svc"}},
		Dependencies: []ctis.Dependency{{Name: "lodash", Version: "4.17.21", PURL: "pkg:npm/lodash@4.17.21"}}}
	run := func(channel string, rules packageRules, res *software.PackageWriteResult) (software.PackageSnapshot, *Output) {
		t.Helper()
		w, out := &fakePackageWriter{res: res}, &Output{}
		if err := NewComponentProcessor(w, slog.Default()).ProcessBatch(context.Background(), shared.NewID(), report,
			map[string]shared.ID{"r": asset}, channel, rules, out); err != nil {
			t.Fatal(err)
		}
		return w.snaps[0], out
	}
	rules := packageRules{observedAt: at, complete: true}
	if s, out := run(software.ChannelSensor, rules, nil); !s.ObservedAt.Equal(at) || !s.Complete || out.PackagesNote != "" {
		t.Fatalf("sensor list: %v, complete %v, note %q", s.ObservedAt, s.Complete, out.PackagesNote)
	}
	// A list that may leave packages out is never complete.
	if s, _ := run(software.ChannelCI, rules, nil); !s.ObservedAt.Equal(at) || s.Complete {
		t.Fatalf("CI list: %v, complete %v", s.ObservedAt, s.Complete)
	}
	addOnly := rules
	addOnly.addOnly = true
	if s, _ := run(software.ChannelSensor, addOnly, nil); s.Complete || s.Replace {
		t.Fatalf("add only: %+v", s)
	}
	// A list left out as older is said, with the time of the known one.
	known := at.AddDate(0, 0, 3)
	_, out := run(software.ChannelSensor, rules, &software.PackageWriteResult{
		OlderPackageLists: software.OlderPackageLists{OlderLists: 2, OlderPackages: 7, KnownListAt: &known}})
	if out.PackagesNotRecorded != 7 || !strings.Contains(out.PackagesNote, "older than the list of 2026-12-04 08:00 UTC: nothing changed for 2 files") {
		t.Fatalf("older list: %d not recorded, note %q", out.PackagesNotRecorded, out.PackagesNote)
	}
}
