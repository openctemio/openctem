package handler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The details kept in a finding's metadata are read with the finding. The tools
// for AI applications do not carry them.
func TestKeptDetails_ReadWithTheFindingOnly(t *testing.T) {
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSAST, "example-scanner",
		vulnerability.SeverityHigh, "msg")
	if err != nil {
		t.Fatal(err)
	}
	f.SetMetadata("reported_misconfiguration", json.RawMessage(`{"cause":"KEPT-VALUE"}`))
	holds := func(v any) bool {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(raw), "KEPT-VALUE")
	}
	resp := toFindingResponse(f, noSecrets(t, f))
	if !holds(resp) {
		t.Error("a reader of the finding does not get the kept details")
	}
	if holds(toFindingDTO(f, "", true)) {
		t.Error("an AI application gets the kept details")
	}
	if holds(toFindingExportRow(resp)) {
		t.Error("the export holds the kept details")
	}
}
