package handler

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func observedFinding(tool string, status vulnerability.FindingStatus, observation vulnerability.ObservationState, held ...string) *vulnerability.Finding {
	f := vulnerability.ReconstituteFinding(vulnerability.FindingData{
		ID: shared.MustIDFromString("018f5a1e-0000-7000-8000-0000000000f1"), TenantID: shared.MustIDFromString(detailsTenant),
		AssetID: shared.NewID(), Source: vulnerability.FindingSourceSCA, ToolName: tool, Title: "t", Message: "m",
		Severity: vulnerability.SeverityHigh, Status: status, ObservationState: string(observation),
		LastSeenAt: time.Date(2026, 12, 3, 22, 0, 0, 0, time.UTC),
	})
	f.Hold(held...)
	return f
}

// An assistant reads that a finding was not seen in later checks, or is held,
// and is never told that it is over.
func TestMCP_FindingSaysNotSeenAndHeld(t *testing.T) {
	h, fr, _ := detailsHandler(t, vulnerability.FindingSourceSCA)
	one := func(f *vulnerability.Finding) (get map[string]any, row map[string]any, all string) {
		fr.finding, fr.listData, fr.listTotal = f, []*vulnerability.Finding{f}, 1
		get, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", `{`+findingArg+`}`)
		if failed {
			t.Fatalf("%v", get)
		}
		list, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "list_findings", `{}`)
		if failed {
			t.Fatalf("%v", list)
		}
		u, _ := list["untrusted_data"].(map[string]any)
		rows, _ := u["findings"].([]any)
		if len(rows) != 1 {
			t.Fatalf("%v", list)
		}
		raw, _ := json.Marshal([]any{get, list})
		got, _ := get["untrusted_data"].(map[string]any)
		if got == nil {
			got = get
		}
		row, _ = rows[0].(map[string]any)
		return got, row, string(raw)
	}
	text := func(m map[string]any) string {
		raw, _ := json.Marshal(m)
		return string(raw)
	}

	get, row, _ := one(observedFinding("version-match", vulnerability.FindingStatusNew, vulnerability.ObservationStale, "edge_block_page", "throttled_response"))
	for _, want := range []string{
		"The version was not seen in later checks since 2026-12-03. This does not mean it is fixed: check the software or ask for a retest.",
		"block page", "edge_block_page", "rate", "throttled_response",
	} {
		if !strings.Contains(text(get), want) {
			t.Errorf("get_finding does not say %q: %s", want, text(get))
		}
	}
	if row["not_seen_since"] == nil || !strings.Contains(text(row), `"held":["edge_block_page","throttled_response"]`) {
		t.Errorf("list row: %v", row)
	}

	get, _, _ = one(observedFinding("other-tool", vulnerability.FindingStatusNew, vulnerability.ObservationStale))
	if !strings.Contains(text(get), "The finding was not seen in later checks since 2026-12-03.") {
		t.Errorf("other detector: %s", text(get))
	}

	// Seen and not held, or closed: no flag and no note.
	for name, f := range map[string]*vulnerability.Finding{
		"present": observedFinding("version-match", vulnerability.FindingStatusNew, "present"),
		"closed":  observedFinding("version-match", vulnerability.FindingStatusResolved, vulnerability.ObservationStale, "edge_block_page"),
	} {
		_, row, all := one(f)
		if strings.Contains(all, "not_seen") || strings.Contains(all, `"held`) || row["not_seen_since"] != nil {
			t.Errorf("%s: %s", name, all)
		}
	}
}

func TestMCP_NotSeenNote(t *testing.T) {
	for want, f := range map[string]vulnerability.CVEExposureFindings{
		"":                               {Active: 3},
		"2 of 3 active findings were":    {Active: 3, NotSeen: 2},
		"All 3 active findings were not": {Active: 3, NotSeen: 3},
	} {
		got := mcpNotSeenNote(f)
		if want == "" && got != "" || !strings.HasPrefix(got, want) {
			t.Errorf("%+v: %q", f, got)
		}
		if got != "" && !strings.Contains(got, "does not mean they are fixed") {
			t.Errorf("the note may read as over: %q", got)
		}
	}
}
