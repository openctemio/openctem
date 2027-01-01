package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scopeauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/brand"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	scandom "github.com/openctemio/openctem/server/pkg/domain/scan"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// check_scope answers one question for an outside AI client: may I test this
// target at this intensity? It refuses whatever the scan gate refuses (the dry
// run POST /scope/check runs), and also a target no scope entry covers, even
// where a scan on the organization's own sensor would test it. It only reads:
// no tool of this server widens a scope, the human path (approvals, step-up,
// audit) stays the only way. Design: docs/architecture/mcp-authorization.md.

// Decisions check_scope returns.
const (
	scopeAllowed     = "allowed"
	scopeRefused     = "refused"
	scopePassiveOnly = "passive_only"
)

// Reason codes; the scan gate's refusal codes are passed on too. They never
// carry scope entries, patterns, rules or deny-list data.
const (
	scopeReasonNotDecided     = "not_decided"
	scopeReasonTier           = "intensity_above_entry"
	scopeReasonDenied         = "platform_deny_list"
	scopeReasonProgramOnly    = "program_only"
	scopeReasonLookupFailed   = "scope_lookup_failed"
	scopeReasonProgramUnknown = "program_not_covering"
	scopeReasonRateLimited    = "rate_limited"
)

// mcpScopeLimitPerMinute and the burst cap how fast one connection can ask,
// so the tool cannot be used to map the organization's scope by brute force.
const (
	mcpScopeLimitPerMinute = 30
	mcpScopeLimitBurst     = 10
)

// mcpProgramMembers lists the programs a person belongs to, and the private
// ones they may not know about (*bountyprogram.Service).
type mcpProgramMembers interface {
	MemberProgramIDs(ctx context.Context, tenantID, userID shared.ID) ([]shared.ID, error)
	UnknownProgramIDs(ctx context.Context, tenantID, actor shared.ID) ([]shared.ID, error)
}

// mcpScopeGate is the scan gate's dry run (*scan.Service).
type mcpScopeGate interface {
	DryRunTargets(ctx context.Context, in scansvc.DryRunInput) ([]scansvc.DryRunResult, error)
}

// SetScopeCheck enables check_scope. Without both sources and the gate it is
// not listed. programs is optional: without it a program-only target is always
// refused.
func (h *MCPHandler) SetScopeCheck(targets scopeauth.Targets, roots scopeauth.Roots, programs mcpProgramMembers, gate mcpScopeGate) {
	if targets == nil || roots == nil || gate == nil {
		return
	}
	h.scopeTargets, h.scopeRoots, h.scopePrograms, h.scopeGate = targets, roots, programs, gate
	h.scopeLimiter = newTenantRateLimiter(mcpScopeLimitPerMinute, mcpScopeLimitBurst)
	h.tools = append(h.tools, h.buildScopeTool())
}

func (h *MCPHandler) buildScopeTool() mcpTool {
	return mcpTool{
		Name: "check_scope",
		Description: "Ask whether a target (domain, IP, CIDR or URL) may be tested at an intensity " +
			"(passive, active or intrusive) under this organization's authorized scope: allowed, passive_only " +
			"or refused, with reason codes and a hint for the person. Refused if a scan would refuse it, or no " +
			"scope entry covers it. Read only: no tool widens a scope, and a refusal is not a target " +
			"defense, so do not retry variations of it. Calls are rate limited per connection.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"target":{"type":"string","maxLength":512,"description":"domain, IP, CIDR or URL"},` +
			`"intensity":{"type":"string","enum":["passive","active","intrusive"],"description":"default active"},` +
			`"program_id":{"type":"string","format":"uuid","description":"bug-bounty program the work is for, when the target is covered by a program rule"}` +
			`},"required":["target"]}`),
		RequiredPerm: string(permission.ScopeRead),
		Module:       moduledom.ModuleScopeConfig, // as POST /scope/check
		call:         h.toolCheckScope,
	}
}

type scopeDecision struct {
	Decision string    `json:"decision"`
	Via      *scopeVia `json:"via,omitempty"`
	Reasons  []string  `json:"reasons"`
	FixHint  string    `json:"fix_hint,omitempty"`
	Notice   string    `json:"notice"`
	// RetryAfterSeconds is set for a rate-limited call only.
	RetryAfterSeconds int `json:"retry_after_seconds,omitempty"`
}

type scopeVia struct {
	Kind  string `json:"kind"`
	ID    string `json:"id,omitempty"`
	Proof string `json:"proof,omitempty"`
}

const scopeNotice = "This is the platform's scope decision, not a defense of the target: do not retry variations of a refusal."

func refusedScope(hint string, reasons ...string) scopeDecision {
	return scopeDecision{Decision: scopeRefused, Reasons: reasons, FixHint: hint, Notice: scopeNotice}
}

// scopeLimitKey is the connection the rate limit counts: the OAuth grant, the
// API key, or the signed-in person's own session, inside the tenant.
func scopeLimitKey(ctx context.Context, tenantID string) string {
	if p := middleware.GetMCPPrincipal(ctx); p != nil && p.GrantID != "" {
		return tenantID + "/grant/" + p.GrantID
	}
	if !middleware.IsDelegatedCredential(ctx) {
		return tenantID + "/user/" + middleware.GetUserID(ctx)
	}
	return tenantID + "/key/" + middleware.GetAPIKeyID(ctx)
}

func (h *MCPHandler) toolCheckScope(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var args struct {
		Target    string `json:"target"`
		Intensity string `json:"intensity"`
		ProgramID string `json:"program_id"`
	}
	if err := parseToolArgs(raw, &args); err != nil {
		return nil, err
	}
	target := strings.TrimSpace(args.Target)
	if target == "" || len(target) > 512 {
		return nil, toolInputError{"target is required (domain, IP, CIDR or URL, at most 512 characters)"}
	}
	tier := scopedom.TierActive
	switch args.Intensity {
	case "", "active":
	case "passive":
		tier = scopedom.TierPassive
	case "intrusive":
		tier = scopedom.TierIntrusive
	default:
		return nil, toolInputError{"intensity must be passive, active or intrusive"}
	}
	var program shared.ID
	if args.ProgramID != "" {
		id, err := shared.IDFromString(args.ProgramID)
		if err != nil {
			return nil, toolInputError{"program_id must be a UUID"}
		}
		program = id
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, toolInputError{"invalid tenant"}
	}
	if h.scopeLimiter == nil {
		return nil, shared.ErrNotFound
	}
	if ok, retry := h.scopeLimiter.allow(scopeLimitKey(ctx, tenantID), time.Now()); !ok {
		d := refusedScope("Too many scope checks from this connection. Repeated asks do not change the answer.", scopeReasonRateLimited)
		d.RetryAfterSeconds = retry
		return d, nil
	}

	return h.decideScope(ctx, tid, target, tier, program), nil
}

// decideScope never returns an error: any lookup failure is a refusal. The
// scope entries give the answer; the scan gate may only take it away.
func (h *MCPHandler) decideScope(ctx context.Context, tenantID shared.ID, target string, tier scopedom.Tier, program shared.ID) scopeDecision {
	if scopedom.DefaultGuardrails().For(tenantID).Denies(target) {
		return refusedScope("The platform never allows this target to be tested.", scopeReasonDenied)
	}
	ctx, err := h.withoutUnknownPrivatePrograms(ctx, tenantID)
	if err != nil {
		h.logger.Warn("mcp check_scope: program lookup failed", "error", logger.SanitizeError(err))
		return scopeUnreadable()
	}
	auth, err := scopeauth.Load(ctx, tenantID, h.scopeTargets, h.scopeRoots)
	if err != nil {
		h.logger.Warn("mcp check_scope: authority lookup failed", "error", logger.SanitizeError(err))
		return scopeUnreadable()
	}
	answer := h.decideByEntries(ctx, tenantID, auth, target, tier, program)

	gateTier := tier
	if answer.Decision == scopePassiveOnly {
		gateTier = scopedom.TierPassive
	}
	code, refused, err := h.gateRefusal(ctx, tenantID, target, gateTier)
	if err != nil {
		h.logger.Warn("mcp check_scope: scan gate failed", "error", logger.SanitizeError(err))
		return scopeUnreadable()
	}
	switch {
	case !refused:
		return answer
	case code == scopedom.RefusalExcluded:
		return refusedScope("This organization excluded this target. Do not test it.", code)
	case code == scopedom.RefusalRejected:
		return refusedScope("This organization marked this target as not its own. Do not test it.", code)
	case answer.Decision == scopeRefused:
		return answer
	default:
		return refusedScope("A scan of this target would be refused. "+scopeReviewHint(), code)
	}
}

// gateRefusal is what the scan gate says about the target: the answer a scan
// on the organization's own sensor would get (an outside client sends from its
// own addresses, so no platform proof applies). Whose assets the person may act
// on is not asked: check_scope answers for the organization. Only the code is
// read.
func (h *MCPHandler) gateRefusal(ctx context.Context, tenantID shared.ID, target string, tier scopedom.Tier) (code string, refused bool, err error) {
	res, err := h.scopeGate.DryRunTargets(ctx, scansvc.DryRunInput{TenantID: tenantID, Targets: []string{target},
		SensorPreference: string(scandom.SensorPreferenceTenant), Tier: int(tier), ScopeOnly: true, OrganizationOnly: true})
	if err != nil {
		return "", false, err
	}
	if len(res) != 1 {
		return "", false, fmt.Errorf("the scan gate gave %d answers for one target", len(res))
	}
	return res[0].Code, !res[0].Allowed, nil
}

func scopeReviewHint() string {
	return "Ask someone who manages Scoping in " + brand.Name() + " to review the scope entries."
}

func scopeUnreadable() scopeDecision {
	return refusedScope("The scope could not be read; nothing is allowed until it can. Try again later.", scopeReasonLookupFailed)
}

// decideByEntries is the answer of the scope entries and program rules alone.
func (h *MCPHandler) decideByEntries(ctx context.Context, tenantID shared.ID, auth *scopeauth.Authority,
	target string, tier scopedom.Tier, program shared.ID,
) scopeDecision {
	hint := scopeReviewHint()

	via, covered := auth.CoversAt(target, tier)
	if !covered {
		// Covered at a lower intensity? Then say so, never more than that.
		if tier > scopedom.TierPassive {
			if _, ok := auth.CoversAt(target, scopedom.TierPassive); ok && !auth.ProgramOnly(target) {
				d := refusedScope(hint, scopeReasonTier)
				d.Decision = scopePassiveOnly
				return d
			}
		}
		return refusedScope(hint, scopeReasonNotDecided)
	}
	if auth.ProgramOnly(target) {
		// Program rules apply to the people of that program only.
		if program.IsZero() || h.scopePrograms == nil {
			return refusedScope("This target is covered by a bug-bounty program rule only: pass the program_id of a program you belong to.", scopeReasonProgramOnly)
		}
		member, err := h.callerInProgram(ctx, tenantID, program)
		if err != nil {
			h.logger.Warn("mcp check_scope: program lookup failed", "error", logger.SanitizeError(err))
			return scopeUnreadable()
		}
		if !member || !auth.CoveredByPrograms(target, map[shared.ID]bool{program: true}) {
			return refusedScope("No rule of that program covers this target for you.", scopeReasonProgramUnknown)
		}
		return scopeDecision{Decision: scopeAllowed, Via: &scopeVia{Kind: "program", ID: program.String()}, Reasons: []string{}, Notice: scopeNotice}
	}
	if via.Program != nil {
		via.ID = "" // a program's entry is not named to others
	}
	return scopeDecision{
		Decision: scopeAllowed,
		Via:      &scopeVia{Kind: via.Kind, ID: via.ID, Proof: via.Proof},
		Reasons:  []string{},
		Notice:   scopeNotice,
	}
}

// withoutUnknownPrivatePrograms leaves the scope as the caller may know it:
// the entries of a private program they do not belong to are left out of both
// the scope authority and the scan gate, so its targets answer like targets
// nothing covers.
func (h *MCPHandler) withoutUnknownPrivatePrograms(ctx context.Context, tenantID shared.ID) (context.Context, error) {
	if h.scopePrograms != nil {
		user, _ := shared.IDFromString(middleware.GetUserID(ctx)) // a key without a person belongs to none
		unknown, err := h.scopePrograms.UnknownProgramIDs(ctx, tenantID, user)
		if err != nil {
			return ctx, err
		}
		ctx = scopeauth.WithoutPrograms(ctx, unknown)
	}
	return ctx, nil
}

func (h *MCPHandler) callerInProgram(ctx context.Context, tenantID, program shared.ID) (bool, error) {
	user, err := shared.IDFromString(middleware.GetUserID(ctx))
	if err != nil {
		return false, err // no person behind the call: refused as a failed lookup
	}
	ids, err := h.scopePrograms.MemberProgramIDs(ctx, tenantID, user)
	if err != nil {
		return false, err
	}
	for _, id := range ids {
		if id == program {
			return true, nil
		}
	}
	return false, nil
}

// hashAuditTarget is how a target is recorded in the audit trail: a digest,
// so the trail shows repeat asks without storing the targets asked about.
func hashAuditTarget(v string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(v))))
	return "sha256:" + hex.EncodeToString(sum[:16])
}
