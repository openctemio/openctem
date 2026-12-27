package handler

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	assistantapp "github.com/openctemio/openctem/server/internal/app/assistant"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The tool registry as the in-product assistant reads it. Design and the
// permission rule: docs/architecture/ai-assistant.md.
//
// Security model: the assistant acts with exactly the asking person's
// permissions, never more.
//   - Only the person's own session may use it: a delegated credential (an
//     `oct_` key or an MCP connection) is refused, so the view never runs with
//     a key's scopes or an AI principal.
//   - Read tools only: a tool that changes data (Write) or files a request
//     (Propose) is not part of the view and answers as an unknown tool.
//   - Every call runs the same core as an MCP call (toolGate, execTool): the
//     module gate and the permission check at call time on the context the
//     caller passes, the executor with the person's data scope and the same
//     administrator bypass their REST request has (callerIsAdmin), the result
//     guard and the size cap. Nothing is cached between calls or people.
//   - The tenant is the session's; tool arguments never carry one.
//   - Every call is audited (assistant.tool_called) with the same sanitized
//     argument summary as an MCP call.

// SessionTool is one tool the assistant may call.
type SessionTool struct {
	Name        string
	Description string
	InputSchema json.RawMessage
	// Class is the most sensitive data the tool returns (sessionToolClasses).
	Class aipolicy.Class
}

// Tools the registry and the assistant's own view both define.
const (
	toolNameListFindings = "list_findings"
	toolNameFindingStats = "finding_stats"
)

// sessionToolClasses names every tool of the view and the most sensitive
// data class of its result. It is the allow list too: a read tool added to
// the registry stays out of the assistant until it is classed here, and a
// tool whose REST route needs a recent second factor must not be.
//
//   - internal: the organization's facts. Raw evidence, code and pentest
//     prose inside such a result are dropped below the restricted ceiling
//     (internal/app/assistant, restrictedFields).
//   - restricted: the pentest write-up and what surrounds it.
//   - public: the vulnerability catalog and the guides.
var sessionToolClasses = map[string]aipolicy.Class{
	toolNameListFindings:       aipolicy.ClassInternal,
	"get_finding":              aipolicy.ClassInternal,
	toolNameFindingStats:       aipolicy.ClassInternal,
	"list_active_cves":         aipolicy.ClassInternal,
	"explain_finding_priority": aipolicy.ClassInternal,
	"list_finding_transitions": aipolicy.ClassInternal,
	"get_exposure_chains":      aipolicy.ClassInternal,
	"list_remediation_groups":  aipolicy.ClassInternal,
	"list_assets":              aipolicy.ClassInternal,
	toolNameSearchAssets:       aipolicy.ClassInternal,
	toolNameGetAsset:           aipolicy.ClassInternal,
	"compliance_posture":       aipolicy.ClassInternal,
	"check_scope":              aipolicy.ClassInternal,
	"list_campaigns":           aipolicy.ClassInternal,
	"my_work":                  aipolicy.ClassInternal,
	"list_tasks":               aipolicy.ClassInternal,
	"get_task":                 aipolicy.ClassInternal,
	"get_status":               aipolicy.ClassInternal,
	"campaign_report_stats":    aipolicy.ClassInternal,
	"list_finding_templates":   aipolicy.ClassRestricted,
	"get_campaign":             aipolicy.ClassRestricted,
	"list_campaign_findings":   aipolicy.ClassRestricted,
	"get_pentest_finding":      aipolicy.ClassRestricted,
	"list_retests":             aipolicy.ClassRestricted,
	"list_scans":               aipolicy.ClassInternal,
	"list_sensors":             aipolicy.ClassInternal,
	"scope_summary":            aipolicy.ClassInternal,
	"get_vulnerability":        aipolicy.ClassPublic,
	"get_guide":                aipolicy.ClassPublic,
	"about_connection":         aipolicy.ClassInternal,
}

// SessionToolResult is the outcome of one call: the guarded JSON text, or a
// typed error whose message is safe to show.
type SessionToolResult struct {
	Text         string
	ErrorCode    string
	ErrorMessage string
	Retryable    bool
}

// Failed reports a refused or failed call.
func (r SessionToolResult) Failed() bool { return r.ErrorCode != "" }

// Error codes of a refused call besides the MCP codes.
const (
	// SessionToolUnknown is a name that is not a read tool of the view.
	SessionToolUnknown = "unknown_tool"
	// SessionToolNotSession is a call that does not come from a person's
	// own session.
	SessionToolNotSession = "session_required"
)

// SessionTools is the registry view bound to one request of the person's
// session (the request names the audit entry's client address and agent).
type SessionTools struct {
	h *MCPHandler
	r *http.Request
	// extra are read tools only the person's session has
	// (assistant_rest_tools.go), or that take the place of the registry's
	// tool of the same name (assistant_finding_tools.go,
	// assistant_asset_tools.go).
	extra []mcpTool
}

// each calls f with every tool of the registry and the session's own, until f
// returns false.
func (s SessionTools) each(f func(*mcpTool) bool) {
	seen := map[string]bool{}
	for _, list := range [][]mcpTool{s.extra, s.h.tools} {
		for i := range list {
			if seen[list[i].Name] {
				continue
			}
			seen[list[i].Name] = true
			if !f(&list[i]) {
				return
			}
		}
	}
}

// SessionTools returns the view for r. The view refuses every call when r
// was not made by a person's own session.
func (h *MCPHandler) SessionTools(r *http.Request) SessionTools {
	return SessionTools{h: h, r: r}
}

// sessionCaller reports whether ctx is a person's own session in a tenant.
func sessionCaller(ctx context.Context) bool {
	return !middleware.IsDelegatedCredential(ctx) && middleware.GetUserID(ctx) != "" && middleware.GetTenantID(ctx) != ""
}

// sessionReadTool reports whether t belongs to the view.
func sessionReadTool(t *mcpTool) bool {
	return !t.Write && !t.Propose && t.class().Valid()
}

// List returns the read tools the person can run now: those whose module is
// on and whose permission the session holds.
func (s SessionTools) List(ctx context.Context) []SessionTool {
	if s.h == nil || !sessionCaller(ctx) {
		return nil
	}
	tenantID := middleware.GetTenantID(ctx)
	ctx, err := s.h.withActs(ctx, tenantID)
	if err != nil {
		s.h.logger.Warn("assistant: organization policy", "error", logger.SanitizeError(err))
		return nil
	}
	out := make([]SessionTool, 0, len(s.h.tools))
	s.each(func(t *mcpTool) bool {
		if sessionReadTool(t) && s.h.toolGate(ctx, tenantID, t) == nil {
			out = append(out, SessionTool{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema,
				Class: t.class()})
		}
		return true
	})
	return out
}

const areaAssets = "assets"

// areaNames is how the model calls what a read permission opens. A permission
// of a read tool without a name here is a test failure.
var areaNames = map[string]string{
	string(permission.FindingsRead):             assetSecFindings,
	string(permission.AssetsRead):               areaAssets,
	string(permission.VulnerabilitiesRead):      "the vulnerability catalog",
	string(permission.ScansRead):                "scans",
	string(permission.SensorsRead):              "sensors",
	string(permission.ScopeRead):                "scope",
	string(permission.AttackPathsRead):          "attack paths",
	string(permission.ComplianceFrameworksRead): "compliance",
	string(permission.RemediationRead):          "remediation tasks",
	string(permission.PentestCampaignsRead):     "pentest campaigns",
	string(permission.PentestFindingsRead):      "pentest findings",
	string(permission.PentestRetestsRead):       "pentest retests",
	string(permission.PentestTemplatesRead):     "pentest finding templates",
}

// Closed are the areas the person lacks the permission for, of the modules the
// organization has on. It reads permissions only, so it says nothing about what
// the organization has.
func (s SessionTools) Closed(ctx context.Context) []assistantapp.Area {
	if s.h == nil || !sessionCaller(ctx) {
		return nil
	}
	tenantID := middleware.GetTenantID(ctx)
	var out []assistantapp.Area
	s.each(func(t *mcpTool) bool {
		if !sessionReadTool(t) {
			return true
		}
		if e := s.h.toolGate(ctx, tenantID, t); e == nil || e.Code != mcpErrPermissionDenied {
			return true
		}
		for i := range out {
			if out[i].Needs == t.RequiredPerm {
				out[i].Tools = append(out[i].Tools, t.Name)
				return true
			}
		}
		out = append(out, assistantapp.Area{Name: areaNames[t.RequiredPerm], Needs: t.RequiredPerm, Tools: []string{t.Name}})
		return true
	})
	return out
}

// Call runs one read tool as the person. ctx is the person's request
// context, possibly with a permission set refreshed since the request began:
// the gate reads it at this moment, so a permission revoked mid-conversation
// refuses the next call.
func (s SessionTools) Call(ctx context.Context, name string, args json.RawMessage) SessionToolResult {
	if s.h == nil || !sessionCaller(ctx) {
		return SessionToolResult{ErrorCode: SessionToolNotSession, ErrorMessage: "the assistant runs only on your own signed-in session"}
	}
	tenantID := middleware.GetTenantID(ctx)
	ctx, err := s.h.withActs(ctx, tenantID)
	if err != nil {
		s.h.logger.Warn("assistant: organization policy", "error", logger.SanitizeError(err))
		return SessionToolResult{ErrorCode: mcpErrUnavailable, ErrorMessage: "the organization's settings could not be read; try again", Retryable: true}
	}
	var tool *mcpTool
	s.each(func(t *mcpTool) bool {
		if t.Name == name && sessionReadTool(t) {
			tool = t
		}
		return tool == nil
	})
	if tool == nil {
		s.audit(ctx, tenantID, &mcpTool{Name: mcpUnknownName}, args, auditdom.ResultDenied, true, 0, auditRequestedName, auditName(name))
		return SessionToolResult{ErrorCode: SessionToolUnknown, ErrorMessage: "no such read tool"}
	}
	if terr := s.h.toolGate(ctx, tenantID, tool); terr != nil {
		s.audit(ctx, tenantID, tool, args, auditdom.ResultDenied, true, 0)
		return failedResult(*terr)
	}
	// Read-only at the database too: only the call runs in this context, not
	// the audit entry or the conversation.
	text, terr := s.h.callTool(aianalysis.WithAssist(ctx), tenantID, tool, args)
	if terr != nil {
		s.audit(ctx, tenantID, tool, args, auditdom.ResultFailure, true, len(text))
		return failedResult(*terr)
	}
	s.audit(ctx, tenantID, tool, args, auditdom.ResultSuccess, false, len(text))
	return SessionToolResult{Text: string(text)}
}

func failedResult(e mcpError) SessionToolResult {
	return SessionToolResult{ErrorCode: e.Code, ErrorMessage: e.Message, Retryable: e.Retryable}
}

// audit records one assistant tool call. Nil-safe like auditToolCall; the
// argument summary is sanitized the same way (ids and enum-like scalars
// only), so the trail never holds free text or result data.
func (s SessionTools) audit(ctx context.Context, tenantID string, tool *mcpTool, args json.RawMessage, result auditdom.Result, isError bool, resultSize int, extra ...string) {
	if s.h.audit == nil {
		return
	}
	toolName := tool.Name
	names, _ := toolArguments(tool.InputSchema)
	event := auditapp.AuditEvent{
		Action:       auditdom.ActionAssistantToolCalled,
		ResourceType: auditdom.ResourceTypeMCPTool,
		ResourceID:   toolName,
		Result:       result,
		Severity:     auditdom.SeverityLow,
		Message:      "Assistant tool called: " + toolName,
		Metadata: map[string]any{
			mcpAuditTool:    toolName,
			mcpAuditIsError: isError,
			"result_size":   resultSize,
			mcpAuditArgs:    sanitizeMCPArgs(names, args),
		},
	}
	addAuditMetadata(event.Metadata, extra)
	actx := auditapp.AuditContext{
		TenantID:   tenantID,
		ActorID:    middleware.GetUserID(ctx),
		ActorEmail: auditActorEmail(ctx),
		RequestID:  middleware.GetRequestID(ctx),
	}
	if s.r != nil {
		actx.ActorIP = auditClientIP(s.r)
		actx.UserAgent = s.r.UserAgent()
	}
	auditapp.RecordOrWarn(ctx, s.h.logger, s.h.audit, actx, event)
}

// class is the most sensitive data the tool returns; the table names the
// tools from before the field.
func (t *mcpTool) class() aipolicy.Class {
	if t.Class != "" {
		return t.Class
	}
	return sessionToolClasses[t.Name]
}
