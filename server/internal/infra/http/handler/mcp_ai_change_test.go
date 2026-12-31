package handler

import (
	"context"
	"encoding/json"
	"testing"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Every tool that changes something is either recorded when its change runs
// at once, or listed with the reason it is not (docs/specs/ai-acts.md).
func TestAIChange_EveryChangingToolIsRecordedOrListed(t *testing.T) {
	changing := map[string]bool{}
	for _, tool := range changingTools(newFullMCP()) {
		changing[tool.Name] = true
		_, recorded := mcpRecordedChanges[tool.Name]
		why, listed := mcpUnrecordedChanges[tool.Name]
		switch {
		case recorded == listed:
			t.Errorf("%s: recorded %t, listed %t; it must be exactly one", tool.Name, recorded, listed)
		case listed && why == "":
			t.Errorf("%s: listed without a reason", tool.Name)
		}
	}
	for name := range mcpRecordedChanges {
		if !changing[name] {
			t.Errorf("%s is recorded but is no changing tool", name)
		}
	}
	for name := range mcpUnrecordedChanges {
		if !changing[name] {
			t.Errorf("%s is listed but is no changing tool", name)
		}
	}
}

// A call that lists its changes is recorded for the findings it lists, each
// with its own reason, masked.
func TestAIChange_ListOfChangesNamesItsFindingsAndReasons(t *testing.T) {
	var tool *mcpTool
	for _, c := range changingTools(newFullMCP()) {
		if c.Name == "update_findings" {
			tool = c
		}
	}
	a, b := shared.NewID(), shared.NewID()
	ctx := context.WithValue(context.Background(), middleware.MCPPrincipalKey, &mcpoauthapp.Principal{
		TenantID: shared.NewID().String(), UserID: shared.NewID().String(), GrantID: shared.NewID().String()})
	args, err := json.Marshal(map[string]any{"changes": []map[string]string{
		{"finding_id": a.String(), "status": "confirmed", "reason": "seen by bob@example.com"},
		{"finding_id": b.String(), "status": "confirmed"}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, err = recordAtOnce(ctx, tool, args)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := vulnerability.AIChangeFrom(ctx)
	if !ok || len(c.Findings) != 2 || c.Findings[0] != a || c.Findings[1] != b {
		t.Fatalf("change: %t %+v", ok, c)
	}
	if why := c.Reasons[a]; why == "" || why == "seen by bob@example.com" || c.Reasons[b] != "" {
		t.Errorf("reasons: %q and %q", why, c.Reasons[b])
	}
}
