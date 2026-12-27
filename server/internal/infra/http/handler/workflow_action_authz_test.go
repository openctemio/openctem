package handler

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

func authzCtx(isAdmin bool, perms ...string) context.Context {
	ctx := context.WithValue(context.Background(), middleware.IsAdminKey, isAdmin)
	return context.WithValue(ctx, middleware.PermissionsKey, perms)
}

func actionCfg(actionType string) *NodeConfigRequest {
	return &NodeConfigRequest{ActionType: actionType}
}

// A member with only AutomationsWrite must NOT be able to build a finding-mutating
// or scan/pipeline action node — that is the privilege-escalation this gate
// closes.
func TestWorkflowActionAuthz_DeniesWithoutResourcePermission(t *testing.T) {
	ctx := authzCtx(false, string(permission.AutomationsWrite))
	cases := []struct {
		action string
		want   permission.Permission
	}{
		{"update_status", permission.FindingsWrite},
		{"assign_user", permission.FindingsWrite},
		{"add_tags", permission.FindingsWrite},
		{"create_ticket", permission.FindingsWrite},
		{"trigger_ai_triage", permission.FindingsWrite},
		{"trigger_scan", permission.ScansWrite},
		// A removed type a stored node may still name: administrators only.
		{"trigger_pipeline", permission.IntegrationsManage},
	}
	for _, tc := range cases {
		perm, ok := authorizeActionConfigs(ctx, actionCfg(tc.action))
		if ok {
			t.Errorf("%s: expected denial, got authorized", tc.action)
		}
		if perm != tc.want {
			t.Errorf("%s: expected missing %q, got %q", tc.action, tc.want, perm)
		}
	}
}

// With the matching per-resource permission, the same nodes are allowed.
func TestWorkflowActionAuthz_AllowsWithResourcePermission(t *testing.T) {
	ctx := authzCtx(false,
		string(permission.AutomationsWrite),
		string(permission.FindingsWrite),
		string(permission.ScansWrite),
	)
	if _, ok := authorizeActionConfigs(ctx,
		actionCfg("update_status"), actionCfg("trigger_scan")); !ok {
		t.Fatal("expected authorization with all resource permissions")
	}
}

// Owners/admins bypass (IsAdmin flag) even with no explicit permissions.
func TestWorkflowActionAuthz_AdminBypass(t *testing.T) {
	ctx := authzCtx(true)
	if _, ok := authorizeActionConfigs(ctx, actionCfg("trigger_scan")); !ok {
		t.Fatal("admin should bypass action permission checks")
	}
}

// Trigger and condition nodes (and a nil config) need nothing beyond the
// workflow permission.
func TestWorkflowActionAuthz_NonGatedNodesIgnored(t *testing.T) {
	ctx := authzCtx(false, string(permission.AutomationsWrite))
	if _, ok := authorizeActionConfigs(ctx,
		nil,
		&NodeConfigRequest{TriggerType: "finding_created"},
		&NodeConfigRequest{ConditionExpr: "trigger.finding.severity == 'critical'"},
	); !ok {
		t.Fatal("trigger and condition nodes must not require extra permissions")
	}
}

// Outbound HTTP sends run data to an address of the editor's choosing: it
// needs integrations:manage. A notification needs integrations:read. An
// action type with no mapping (run_script) is refused to non-admins rather
// than allowed.
func TestWorkflowActionAuthz_OutboundNodesGated(t *testing.T) {
	ctx := authzCtx(false, string(permission.AutomationsWrite), string(permission.FindingsWrite))
	cases := []struct {
		name string
		cfg  *NodeConfigRequest
		want permission.Permission
	}{
		{"http_request", actionCfg("http_request"), permission.IntegrationsManage},
		{"run_script", actionCfg("run_script"), permission.IntegrationsManage},
		{"slack notification", &NodeConfigRequest{NotificationType: "slack"}, permission.IntegrationsRead},
		{"email notification", &NodeConfigRequest{NotificationType: "email"}, permission.IntegrationsRead},
	}
	for _, tc := range cases {
		perm, ok := authorizeActionConfigs(ctx, tc.cfg)
		if ok || perm != tc.want {
			t.Errorf("%s: got (%q, %v), want denial for %q", tc.name, perm, ok, tc.want)
		}
	}
	ok := authzCtx(false, string(permission.IntegrationsManage), string(permission.IntegrationsRead))
	if _, allowed := authorizeActionConfigs(ok, actionCfg("http_request"), &NodeConfigRequest{NotificationType: "slack"}); !allowed {
		t.Fatal("integration holders may build outbound nodes")
	}
}

// The first missing permission short-circuits; a mixed graph is denied if ANY
// action node exceeds the caller's grants.
func TestWorkflowActionAuthz_MixedGraphDeniedOnFirstGap(t *testing.T) {
	ctx := authzCtx(false, string(permission.AutomationsWrite), string(permission.FindingsWrite))
	// update_status OK (FindingsWrite), trigger_scan NOT OK (needs ScansWrite).
	perm, ok := authorizeActionConfigs(ctx, actionCfg("update_status"), actionCfg("trigger_scan"))
	if ok {
		t.Fatal("expected denial on the scan node")
	}
	if perm != permission.ScansWrite {
		t.Fatalf("expected missing %q, got %q", permission.ScansWrite, perm)
	}
}

// The AI step needs the right to ask the AI as well, like a person who asks.
func TestWorkflowActionAuthz_AIStepNeedsBoth(t *testing.T) {
	for _, tc := range []struct {
		held []string
		want permission.Permission
	}{
		{[]string{string(permission.FindingsWrite)}, permission.AITriageTrigger},
		{[]string{string(permission.AITriageTrigger)}, permission.FindingsWrite},
		{[]string{string(permission.FindingsWrite), string(permission.AITriageTrigger)}, ""},
	} {
		if perm, ok := authorizeActionConfigs(authzCtx(false, tc.held...), actionCfg("trigger_ai_triage")); perm != tc.want || ok != (tc.want == "") {
			t.Errorf("held %v: missing %q, ok %v", tc.held, perm, ok)
		}
	}
}
