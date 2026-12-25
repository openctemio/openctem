package handler

// Who reads which name when an exclusion of another name left a target out.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const newName, oldName = "new.example.com", "old.example.com"

func otherNameRule() scopedom.RuleRef {
	return scopedom.RuleRef{Kind: scopedom.RuleExclusion, ID: "rule-1", Pattern: oldName, OtherName: scopedom.OtherNameFormer, KnownAs: oldName}
}

func jsonText(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// general: the reason is there, and nothing that names the exclusion.
func general(text string) bool {
	return strings.Contains(text, `"other_name":"former"`) && !strings.Contains(text, oldName) && !strings.Contains(text, "rule-1")
}

func TestExcludedOtherName_RunPage(t *testing.T) {
	answer := func(ctx context.Context) string {
		run := &RunResponse{ID: shared.NewID().String(), Dispatch: toRunDispatchResponse(map[string]any{
			"excluded_target_count": 1,
			"excluded_targets":      []scanapp.ExcludedTarget{{Target: newName, Rules: []scopedom.RuleRef{otherNameRule()}}},
		})}
		var names *ReaderNames
		if err := names.forRun(ctx, shared.NewID().String(), run); err != nil {
			t.Fatal(err)
		}
		return jsonText(t, run.Dispatch.Excluded)
	}
	if got := answer(callerCtx(false, permission.ScopeRead.String())); !strings.Contains(got, `"known_as":"`+oldName+`"`) || !strings.Contains(got, `"other_name":"former"`) || !strings.Contains(got, "rule-1") {
		t.Errorf("a reader of exclusions gets %s", got)
	}
	if got := answer(callerCtx(false)); !general(got) || !strings.Contains(got, newName) {
		t.Errorf("a reader without exclusions gets %s", got)
	}
}

func TestExcludedOtherName_Preview(t *testing.T) {
	limited := func(sees ...string) *ReaderNames { n, _ := limitedNames(&fakeNames{in: sees}); return n }
	for name, c := range map[string]struct {
		ctx   context.Context
		names *ReaderNames
		named bool
	}{
		"administrator":                       {callerCtx(true), limited(), true},
		"reads exclusions, whole data":        {callerCtx(false, permission.ScopeRead.String()), nil, true},
		"reads exclusions and the asset":      {callerCtx(false, permission.ScopeRead.String()), limited(newName), true},
		"reads exclusions, not the asset":     {callerCtx(false, permission.ScopeRead.String()), limited(), false},
		"reads the asset, not the exclusions": {callerCtx(false), limited(newName), false},
	} {
		p := &scanapp.ZoneRoutingPreview{ExcludedDetail: []scanapp.ExcludedTarget{{Target: newName, Rules: []scopedom.RuleRef{otherNameRule()}}}}
		if err := c.names.forPreview(c.ctx, shared.NewID().String(), []string{newName}, nil, p); err != nil {
			t.Fatal(err)
		}
		got := jsonText(t, p.ExcludedDetail)
		if c.named != strings.Contains(got, `"known_as":"`+oldName+`"`) || c.named == general(got) {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// The same for the exclusion of another site of the host.
func TestExcludedOtherSite_RunPage(t *testing.T) {
	const pattern = "https://app.example.com:9443"
	answer := func(ctx context.Context) string {
		run := &RunResponse{ID: shared.NewID().String(), Dispatch: toRunDispatchResponse(map[string]any{
			"excluded_targets": []scanapp.ExcludedTarget{{Target: "app.example.com", WebOnly: true,
				Rules: []scopedom.RuleRef{{Kind: scopedom.RuleExclusion, ID: "rule-1", Pattern: pattern, OtherSite: true}}}},
		})}
		var names *ReaderNames
		if err := names.forRun(ctx, shared.NewID().String(), run); err != nil {
			t.Fatal(err)
		}
		return jsonText(t, run.Dispatch.Excluded)
	}
	if got := answer(callerCtx(false, permission.ScopeRead.String())); !strings.Contains(got, pattern) || !strings.Contains(got, `"web_only":true`) {
		t.Errorf("a reader of exclusions gets %s", got)
	}
	if got := answer(callerCtx(false)); strings.Contains(got, pattern) || strings.Contains(got, "rule-1") || !strings.Contains(got, `"other_site":true`) {
		t.Errorf("a reader without exclusions gets %s", got)
	}
}
