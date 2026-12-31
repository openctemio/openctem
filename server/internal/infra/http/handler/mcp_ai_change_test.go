package handler

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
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
	ctx := runsAtOnceCtx()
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

// An argument the record cannot read is named to the caller, so that the same
// call is not sent again and again.
func TestAIChange_UnreadableArgumentIsNamed(t *testing.T) {
	ctx := runsAtOnceCtx()
	for _, c := range []struct{ tool, args, names string }{
		{"update_findings", `{"finding_ids":"x"}`, "finding_ids must be"},
		{"update_findings", `{"changes":"x"}`, "changes must be"},
		{"report_fix", `{"note":["x"]}`, "note must be"},
	} {
		var tool *mcpTool
		for _, found := range changingTools(newFullMCP()) {
			if found.Name == c.tool {
				tool = found
			}
		}
		if tool == nil {
			tool = &mcpTool{Name: c.tool, Write: true}
		}
		_, err := recordAtOnce(ctx, tool, json.RawMessage(c.args))
		var bad toolInputError
		if !errors.As(err, &bad) || !strings.Contains(bad.Error(), c.names) {
			t.Errorf("%s %s: %v", c.tool, c.args, err)
		}
	}
}

// runsAtOnceCtx is a connection whose changes nobody has to confirm.
func runsAtOnceCtx() context.Context {
	perms := []string{"findings:status", "findings:fix_apply", "findings:bulk_update"}
	ctx := context.WithValue(context.Background(), middleware.PermissionsKey, perms)
	return context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{
		TenantID: shared.NewID().String(), UserID: shared.NewID().String(), GrantID: shared.NewID().String(),
		HeldAll: true, Scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}, Permissions: perms, RunsAtOnce: true})
}
