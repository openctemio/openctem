package findingimport

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2/importer"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ctisWithBadAssets is a report of good hosts and assets of a type CTIS does
// not know, which the importer leaves out.
func ctisWithBadAssets(good, bad int) string {
	var a []string
	for i := range good {
		a = append(a, fmt.Sprintf(`{"id":"g%d","type":"host","value":"h%d.example.com"}`, i, i))
	}
	for i := range bad {
		a = append(a, fmt.Sprintf(`{"id":"b%d","type":"old_type_name","value":"b%d.example.com"}`, i, i))
	}
	return `{"version":"2.0","$schema":"https://schemas.openctem.io/ctis/2.0/report.json",` +
		`"metadata":{"id":"0192f0a0-0000-7000-8000-000000000001","generated_at":"2026-10-05T12:00:00Z","channel":"manual"},` +
		`"assets":[` + strings.Join(a, ",") + `],"findings":[]}`
}

// The receipts list carries how many assets an upload left out, so a run that
// stored 5 of 38 does not look complete.
func TestImportFile_ReceiptCountsAssetsLeftOut(t *testing.T) {
	svc, _, repo := newSvc(ingest.SourceResolveDryRun)
	fr := svc.ImportFile(context.Background(), Request{TenantID: shared.NewID(), SessionID: "s"}, 0, "a.json",
		strings.NewReader(ctisWithBadAssets(5, 33)), nil)
	if fr.Error != nil {
		t.Fatal(fr.Error.Message)
	}
	if fr.Stats.Assets != 5 || len(repo.finished) != 1 {
		t.Fatalf("assets %d, receipts %d, issues %v", fr.Stats.Assets, len(repo.finished), fr.Issues)
	}
	got := repo.finished[0].Errors
	if len(got) != 1 || got[0].Code != "assets_left_out" || got[0].Index != 0 || got[0].Count != 33 {
		t.Fatalf("receipt errors = %+v, issues %v", got, fr.Issues)
	}

	// Nothing left out: no entry, the run stays clean.
	svc, _, repo = newSvc(ingest.SourceResolveDryRun)
	_ = svc.ImportFile(context.Background(), Request{TenantID: shared.NewID(), SessionID: "s"}, 0, "a.json",
		strings.NewReader(ctisWithBadAssets(5, 0)), nil)
	if len(repo.finished) != 1 || len(repo.finished[0].Errors) != 0 {
		t.Fatalf("receipt errors = %+v", repo.finished)
	}
}

// Assets the ingest itself did not add are counted too; a repeated message for
// one asset is counted once.
func TestAssetsLeftOut(t *testing.T) {
	fr := FileResult{
		Issues: []importer.Issue{
			{Message: `asset host "x" left out: bad`}, {Message: `asset host "x" left out: bad`},
			{Message: `asset host "y" left out: bad`},
			{Message: `asset without an id or with a repeated id "a1": left out`},
			{Message: `7 asset(s) left out: not valid CTIS (first: type)`},
			{Message: `3 finding(s) left out: not valid CTIS`},
			{Message: `more than 10 endpoints: the rest are left out`},
		},
		Ingest: &ingest.Output{AssetsSkippedExcluded: 1, AssetsSkippedOutOfScope: 2, AssetsOverCap: 3, AssetsOverLimit: 4},
	}
	if n := assetsLeftOut(fr); n != 2+1+7+10 {
		t.Fatalf("left out = %d", n)
	}
}
