// Package campaignaccess is the one way server code asks who is on a pentest
// campaign team. The team is direct members plus the current members of
// granted user groups, each with their highest role; the database view
// pentest_campaign_access resolves it, and every reader builds its SQL with
// the helpers here instead of joining the membership tables itself.
//
// It is a leaf package (no domain imports) so that both the pentest and the
// vulnerability domains can use it.
//
// Design: docs/architecture/pentest-campaign-team.md.
package campaignaccess

import (
	"fmt"
	"strings"
)

// View is the effective-team view: one row (tenant_id, campaign_id,
// user_id, role) per person on a campaign team.
const View = "pentest_campaign_access"

// SourcesView lists each source of access (a direct membership with
// group_id NULL, or a granted group's current member).
const SourcesView = "pentest_campaign_access_sources"

// UnpublishedStatuses are the pentest finding statuses a campaign client
// never sees: the testers' work in progress.
var UnpublishedStatuses = []string{"draft", "in_review"}

// PublishingStatus is the status that publishes a pentest finding to the
// campaign client: a reviewer or the lead confirms it.
const PublishingStatus = "confirmed"

// DecidedBeforePublishingStatuses are the statuses a pentest finding can
// reach straight from draft or review, without being published: a finding in
// one of them reached the client only if it was confirmed at some point.
// Every other status a client can be shown (confirmed, in progress, fix
// applied, resolved) is reached only through confirmed.
var DecidedBeforePublishingStatuses = []string{"false_positive", "accepted", "duplicate"}

// ClientRole is the read-only role of the tested organization's people.
const ClientRole = "client"

func quotedList(values []string) string {
	q := make([]string, len(values))
	for i, s := range values {
		q[i] = "'" + s + "'"
	}
	return strings.Join(q, ", ")
}

// PublishedToClientSQL is the one rule for what a campaign client may see of
// the pentest findings of their campaign: a finding published to them at
// least once. It is a condition on the findings row under findingAlias (a
// table name or alias, never caller text):
//   - not a draft and not in review;
//   - and either in a status reached only through confirmed, or in a status
//     that can also be decided before publishing (false positive, accepted,
//     duplicate) with a recorded move to confirmed in the finding's history
//     (finding_activities, status_changed).
//
// So a finding a reviewer rejected straight from review stays with the team,
// while a published finding later closed as a false positive stays visible.
// Every client read uses it: the campaign's findings list and its counts, the
// shared findings list and dashboards (through FindingVisibleSQL), and the
// by-id gates (the finding, its comments, activity, evidence and
// attachments). The history lookup runs only for the rows in a decided
// status and reads the (tenant_id, finding_id) index of finding_activities.
// It is a scalar subquery on purpose: written as EXISTS, the planner may
// hash every status change of every tenant once per statement instead.
func PublishedToClientSQL(findingAlias string) string {
	return fmt.Sprintf(`(%[1]s.status NOT IN (%[2]s) AND (%[1]s.status NOT IN (%[3]s) OR (SELECT TRUE FROM finding_activities pcpub
		WHERE pcpub.tenant_id = %[1]s.tenant_id AND pcpub.finding_id = %[1]s.id
		AND pcpub.activity_type = 'status_changed' AND pcpub.changes->>'new_status' = '%[4]s' LIMIT 1) IS NOT NULL))`,
		findingAlias, quotedList(UnpublishedStatuses), quotedList(DecidedBeforePublishingStatuses), PublishingStatus)
}

// alias names the view inside every subquery here. It must not be a short
// alias another registry rewrites (the asset registry turns "a." into
// "assets." when it reuses list fields in the query language).
const alias = "pca"

// MemberCampaignsSQL is a subquery selecting the campaign_id of every
// campaign the user is on the team of. tenantExpr and userExpr are SQL
// expressions (a placeholder such as "$1" or a column); they must never
// carry caller text.
func MemberCampaignsSQL(tenantExpr, userExpr string) string {
	return fmt.Sprintf("SELECT %[1]s.campaign_id FROM %[2]s %[1]s WHERE %[1]s.tenant_id = %[3]s AND %[1]s.user_id = %[4]s",
		alias, View, tenantExpr, userExpr)
}

// MemberCampaignsWithRolesSQL is MemberCampaignsSQL restricted to the
// effective roles in rolesExpr (an SQL text[] expression).
func MemberCampaignsWithRolesSQL(tenantExpr, userExpr, rolesExpr string) string {
	return MemberCampaignsSQL(tenantExpr, userExpr) + " AND " + alias + ".role = ANY(" + rolesExpr + ")"
}

// ClientFindingSQL is the condition "the user reads this finding as the
// campaign's client": a pentest finding of a campaign where client is their
// role. findingAlias names the findings row (never caller text). It is never
// NULL, so its negation keeps every other row.
func ClientFindingSQL(findingAlias, tenantExpr, userExpr string) string {
	return fmt.Sprintf("(%[1]s.source = 'pentest' AND COALESCE(%[1]s.pentest_campaign_id = ANY(ARRAY(%[2]s AND %[3]s.role = '%[4]s')), FALSE))",
		findingAlias, MemberCampaignsSQL(tenantExpr, userExpr), alias, ClientRole)
}

// RoleSQL is a scalar subquery giving the user's effective role in the
// campaign, NULL when they are not on the team.
func RoleSQL(tenantExpr, campaignExpr, userExpr string) string {
	return fmt.Sprintf("(SELECT %[1]s.role FROM %[2]s %[1]s WHERE %[1]s.tenant_id = %[3]s AND %[1]s.campaign_id = %[4]s AND %[1]s.user_id = %[5]s)",
		alias, View, tenantExpr, campaignExpr, userExpr)
}

// FindingVisibleSQL is the condition under which the user sees a pentest
// finding of the findings row under findingAlias (a table name or alias,
// never caller text): they are on the campaign team, and a client only once
// the finding was published to them (PublishedToClientSQL).
//
// Shape matters for speed: the team subqueries never refer to the finding, so
// each runs once per statement (a reference to the finding's status inside
// them made the database re-run the team lookup for every finding), and
// "= ANY(ARRAY(...))" hands the planner the user's campaign ids up front, so
// a pentest list reads the (tenant_id, pentest_campaign_id) index instead of
// every pentest finding of the tenant. The publication check comes last, on
// the client's own campaign rows only.
func FindingVisibleSQL(findingAlias, tenantExpr, userExpr string) string {
	member := MemberCampaignsSQL(tenantExpr, userExpr)
	campaignCol := findingAlias + ".pentest_campaign_id"
	return fmt.Sprintf("(%s = ANY(ARRAY(%s AND %s.role <> '%s')) OR (%s = ANY(ARRAY(%s)) AND %s))",
		campaignCol, member, alias, ClientRole, campaignCol, member, PublishedToClientSQL(findingAlias))
}

// HiddenFindingsSQL is a subquery selecting the ids of the tenant's pentest
// findings the user may not see: every one FindingVisibleSQL does not admit,
// one without a campaign included. It never refers to an outer row, so a list
// that leaves out what is about such a finding resolves it once.
func HiddenFindingsSQL(tenantExpr, userExpr string) string {
	return fmt.Sprintf("SELECT hf.id FROM findings hf WHERE hf.tenant_id = %s AND hf.source = 'pentest' AND NOT COALESCE(%s, FALSE)",
		tenantExpr, FindingVisibleSQL("hf", tenantExpr, userExpr))
}
