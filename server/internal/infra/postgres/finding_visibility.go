package postgres

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/campaignaccess"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// findingVisibleCond is the one visibility rule for findings rows (under
// alias) read on behalf of a person, the rule of the findings list:
//
//   - the caller's data scope over the finding's asset and assignee
//     (filterspec.AssigneeScopeSQL: an in-scope asset, or a finding assigned
//     to the caller on an asset not hidden from them); a nil scope is an
//     unrestricted caller;
//   - the pentest member rule (findingViewerCond): a pentest finding only
//     for members of its campaign, no unpublished one for its client role.
//
// tenantExpr is a SQL expression for the tenant ("$1"); it never carries
// caller text. The scope arguments are appended to args.
//
// Every repository read that shows a person finding titles, ids, samples or
// counts goes through it (TestFindingReads_UseTheVisibilityRule).
func findingVisibleCond(ctx context.Context, alias, tenantExpr string, scope *shared.DataScope, args []any) (string, []any) {
	cond := sqlTrue
	if scope != nil {
		var scopeArgs []any
		cond, scopeArgs = filterspec.AssigneeScopeSQL(alias+".asset_id", alias+".assigned_to", scope, len(args)+1)
		args = append(args, scopeArgs...)
	}
	return "(" + cond + " AND " + findingViewerCond(ctx, alias, tenantExpr, scope) + ")", args
}

// findingVisibleSetCond is findingVisibleCond for a read that collects from
// all of the tenant's findings at once (filterspec.AssigneeScopeSetSQL): the
// same rows, read another way.
func findingVisibleSetCond(ctx context.Context, alias, tenantExpr string, scope *shared.DataScope, args []any) (string, []any) {
	cond := sqlTrue
	if scope != nil {
		var scopeArgs []any
		cond, scopeArgs = filterspec.AssigneeScopeSetSQL(alias+".asset_id", alias+".assigned_to", scope, len(args)+1)
		args = append(args, scopeArgs...)
	}
	return "(" + cond + " AND " + findingViewerCond(ctx, alias, tenantExpr, scope) + ")", args
}

// findingViewerCond is the pentest member rule of findingVisibleCond for the
// viewer the service recorded on ctx (datascope.Enforcer.WithFindingViewer):
// nothing for an administrator; the campaign rule for anyone else. With no
// viewer recorded, a read with a data scope fails closed to the scope's user
// (a member of only their own campaigns). A read with neither fails closed
// too when it runs for a person's request (the auth middleware recorded the
// caller on ctx): the request's administrator sees everything, anyone else,
// including an API key with no user, gets the campaign rule for that user or
// the zero id (a member of no campaign). Only work with no request caller at
// all (background jobs, system reads) is not narrowed.
func findingViewerCond(ctx context.Context, alias, tenantExpr string, scope *shared.DataScope) string {
	if id, narrowed := findingViewer(ctx, scope); narrowed {
		return findingMemberCond(alias, tenantExpr, id)
	}
	return sqlTrue
}

// factViewerCond is findingViewerCond for a row of the dashboard facts
// (dash_asset_state): a pentest count only for the members of its campaign.
// An open pentest finding is always published, so a campaign's client reads
// the same count as its team.
func factViewerCond(ctx context.Context, alias, tenantExpr string, scope *shared.DataScope) string {
	id, narrowed := findingViewer(ctx, scope)
	if !narrowed {
		return sqlTrue
	}
	return "(" + alias + ".source <> 'pentest' OR " + alias + ".pentest_campaign_id IN (" +
		campaignaccess.MemberCampaignsSQL(tenantExpr, "'"+id.String()+"'::uuid") + "))"
}

// findingViewer is the person the pentest member rule is applied for; narrowed is
// false for an administrator and for work of the system.
func findingViewer(ctx context.Context, scope *shared.DataScope) (id shared.ID, narrowed bool) {
	if v, ok := shared.FindingViewerOf(ctx); ok {
		if v.Admin {
			return shared.ID{}, false
		}
		return v.UserID, true
	}
	if scope != nil {
		return scope.UserID, true
	}
	// A request caller is recorded by either key: a user id (a session, an
	// MCP grant, an API key bound to a user, a platform administrator acting
	// in an organization, whose id is cleared to "") or the admin flag alone
	// (an API key with no user sets IsAdmin=false and no user id).
	uid, hasUser := ctx.Value(logger.ContextKeyUserID).(string)
	admin, hasAdmin := ctx.Value(logger.ContextKeyIsAdmin).(bool)
	if hasUser || hasAdmin {
		if admin {
			return shared.ID{}, false
		}
		// An empty, missing or unparseable id is the zero id: a member of no
		// campaign. A platform administrator acting in an organization (no
		// IsAdmin, user id "") therefore sees no pentest finding: those routes
		// read none, and one that did would not reach campaign data.
		id, _ = shared.IDFromString(uid)
		return id, true
	}
	return shared.ID{}, false
}

// aiAnswerVisibleCond is findingVisibleCond for what an AI wrote about the
// finding. SECURITY: that is a comment of the team, so a pentest campaign's client
// gets none of it (datascope.Enforcer.AssertAIAnswer).
func aiAnswerVisibleCond(ctx context.Context, alias, tenantExpr string, scope *shared.DataScope, args []any) (string, []any) {
	cond, args := findingVisibleCond(ctx, alias, tenantExpr, scope, args)
	if id, narrowed := findingViewer(ctx, scope); narrowed {
		cond = "(" + cond + " AND NOT " + campaignaccess.ClientFindingSQL(alias, tenantExpr, "'"+id.String()+"'::uuid") + ")"
	}
	return cond, args
}

// findingMemberCond renders the pentest member rule for a user id. The id is a parsed
// shared.ID, so the literal never carries caller text.
func findingMemberCond(alias, tenantExpr string, userID shared.ID) string {
	return vulnerability.FindingMemberVisibilitySQL(alias, tenantExpr, "'"+userID.String()+"'::uuid")
}
