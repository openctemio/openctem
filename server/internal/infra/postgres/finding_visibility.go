package postgres

import (
	"context"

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
	if v, ok := shared.FindingViewerOf(ctx); ok {
		if v.Admin {
			return sqlTrue
		}
		return findingMemberCond(alias, tenantExpr, v.UserID)
	}
	if scope != nil {
		return findingMemberCond(alias, tenantExpr, scope.UserID)
	}
	if uid, ok := ctx.Value(logger.ContextKeyUserID).(string); ok {
		if admin, _ := ctx.Value(logger.ContextKeyIsAdmin).(bool); admin {
			return sqlTrue
		}
		// An empty or unparseable id is the zero id: a member of no campaign.
		id, _ := shared.IDFromString(uid)
		return findingMemberCond(alias, tenantExpr, id)
	}
	return sqlTrue
}

// findingMemberCond renders the pentest member rule for a user id. The id is a parsed
// shared.ID, so the literal never carries caller text.
func findingMemberCond(alias, tenantExpr string, userID shared.ID) string {
	return vulnerability.FindingMemberVisibilitySQL(alias, tenantExpr, "'"+userID.String()+"'::uuid")
}
