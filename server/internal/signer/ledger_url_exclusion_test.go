package signer

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/jobsign"
)

// A job for an excluded URL is not signed, however the URL is written.
func TestLedger_URLExclusionBlocksSigning(t *testing.T) {
	s := newService(t, t.TempDir(), newKey(t), enforcing)
	exclude := func(id, pattern string) jobsign.LedgerOp {
		return jobsign.LedgerOp{Op: jobsign.OpPutExclusion, Exclusion: &jobsign.LedgerExclusion{ID: id, Type: "url", Pattern: pattern}}
	}
	mustApply(t, s, change(0, nil, putEntry(entry(tEntry, "domain", "*.example.com", 1, nil)),
		exclude(tExclusion, "https://app.example.com/admin/*"), exclude("e0000000-0000-4000-8000-0000000000e2", "*://old.example.com/*"),
		exclude("e0000000-0000-4000-8000-0000000000e3", "https://app.example.com/report"), exclude("e0000000-0000-4000-8000-0000000000e4", "https://whole.example.com"),
		exclude("e0000000-0000-4000-8000-0000000000e5", "https://app.example.com/x?id=7")))
	for _, target := range []string{
		"https://app.example.com/admin/x", "https://app.example.com:443/admin/x", "https://user@app.example.com/admin/x",
		"https://app.example.com/a/../admin/x", "https://app.example.com//admin/x", "https://old.example.com/", "http://old.example.com/x",
		"https://app.example.com/report", "https://app.example.com/report/2026", "https://whole.example.com/", "https://whole.example.com/x/y", "https://app.example.com/x?id=7",
	} {
		if ref := signTargets(s, "nuclei", target); ref == nil || ref.reason != ReasonTargetExcluded {
			t.Errorf("%s: %+v, want %s", target, ref, ReasonTargetExcluded)
		}
	}
	for _, target := range []string{"https://app.example.com/login", "https://app.example.com:8443/admin/x", "https://new.example.com/",
		"https://app.example.com/reporting", "http://whole.example.com/x", "https://app.example.com/x/y?id=7"} {
		if ref := signTargets(s, "nuclei", target); ref != nil {
			t.Errorf("%s refused: %+v", target, ref)
		}
	}
}
