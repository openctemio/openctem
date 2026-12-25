package scope

// Who is told that scope entries and exclusions wait for approval: the
// administrators, and everybody else who can approve them. A request that
// adds many tells each person once, about all they can approve.

import (
	"context"
	"fmt"
	"html"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/integration"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

type waitingKey struct{}

// waitingNoticesTimeout bounds telling everybody about one request.
const waitingNoticesTimeout = 30 * time.Second

// scopePage is where what waits is decided.
const scopePage = "/scope"

type waitingNotices struct {
	mu         sync.Mutex
	targets    []*scopedom.Target
	exclusions []*scopedom.Exclusion
}

func (w *waitingNotices) addTarget(t *scopedom.Target) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.targets = append(w.targets, t)
}

func (w *waitingNotices) addExclusion(e *scopedom.Exclusion) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.exclusions = append(w.exclusions, e)
}

func waitingFrom(ctx context.Context) *waitingNotices {
	w, _ := ctx.Value(waitingKey{}).(*waitingNotices)
	return w
}

// GatherWaitingNotices returns a context whose changes do not tell anybody
// that an entry waits, and send, which tells them once about all of them.
func (s *Service) GatherWaitingNotices(ctx context.Context) (gather context.Context, send func()) {
	if waitingFrom(ctx) != nil {
		return ctx, func() {}
	}
	ctx = WithRequestPeople(ctx)
	w := &waitingNotices{}
	return context.WithValue(ctx, waitingKey{}, w), func() {
		// The entries wait, also when the caller has left meanwhile.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), waitingNoticesTimeout)
		defer cancel()
		s.tellTargetsWait(ctx, w.targets)
		s.tellExclusionsWait(ctx, w.exclusions)
	}
}

// notifyRequested tells the approvers and the administrators that an entry
// waits for approval: in-app for every administrator and every eligible
// approver, an email to each eligible approver, and the approval_requested
// event on the organization's channels.
func (s *Service) notifyRequested(ctx context.Context, t *scopedom.Target) {
	if w := waitingFrom(ctx); w != nil {
		w.addTarget(t)
		return
	}
	s.NotifyAdminsMsg(ctx, t.TenantID(), "Scope entry awaiting approval", requestBody(t), requestMessage("scope.awaiting_approval", t))
	s.notifyApprovers(ctx, t, "Scope entry awaiting your approval", false)
}

// tellTargetsWait tells once about the waiting entries of one request. A
// program's entries are told one by one: others may not know the program.
func (s *Service) tellTargetsWait(ctx context.Context, targets []*scopedom.Target) {
	own := make([]*scopedom.Target, 0, len(targets))
	for _, t := range targets {
		if t.IsProgramEntry() {
			s.notifyRequested(ctx, t)
			continue
		}
		own = append(own, t)
	}
	switch len(own) {
	case 0:
		return
	case 1:
		s.notifyRequested(ctx, own[0])
		return
	}
	tid := own[0].TenantID()
	n := targetsNotice(own)
	s.NotifyAdminsMsg(ctx, tid, n.title, n.body, n.msg)
	s.enqueueNotice(ctx, tid, nil, string(integration.EventTypeApprovalRequested), n.title, n.body, notificationdom.SeverityMedium)
	if s.approvers == nil {
		return
	}
	all, err := s.approvers.ScopeApprovers(ctx, tid)
	if err != nil {
		s.logger.Warn("scope approvers: list", "error", logger.SanitizeError(err))
		return
	}
	able, err := s.approversByReach(ctx, tid, own, s.approversNeedFullAccess(ctx, tid, own), all)
	if err != nil {
		s.logger.Warn("scope approvers: data scope", "error", logger.SanitizeError(err))
		return
	}
	for i, t := range own {
		able[i] = scopedom.EligibleApprovers(t, able[i])
	}
	admins := s.adminSet(ctx, tid)
	for _, g := range groupByWhatTheyApprove(all, able) {
		theirs := make([]*scopedom.Target, len(g.items))
		for k, i := range g.items {
			theirs[k] = own[i]
		}
		n := targetsNotice(theirs)
		emails := make([]string, 0, len(g.people))
		for _, a := range g.people {
			if a.Email != "" {
				emails = append(emails, a.Email)
			}
			if !admins[a.UserID] {
				s.tellPerson(ctx, tid, a.UserID, n)
			}
		}
		if s.mail != nil && len(emails) > 0 {
			s.mail.SendScopeApprovalMail(ctx, tid.String(), emails, "[Scope] "+n.title, s.targetsMailBody(theirs))
		}
	}
}

// notifyExclusionWaits tells the administrators and the people who can
// approve it that an exclusion waits.
func (s *Service) notifyExclusionWaits(ctx context.Context, e *scopedom.Exclusion) {
	if w := waitingFrom(ctx); w != nil {
		w.addExclusion(e)
		return
	}
	s.tellExclusionsWait(ctx, []*scopedom.Exclusion{e})
}

func (s *Service) tellExclusionsWait(ctx context.Context, exclusions []*scopedom.Exclusion) {
	if len(exclusions) == 0 {
		return
	}
	tid := exclusions[0].TenantID()
	n := exclusionsNotice(exclusions)
	s.NotifyAdminsMsg(ctx, tid, n.title, n.body, n.msg)
	dir, ok := s.approvers.(ExclusionApproverDirectory)
	if !ok || s.inApp == nil {
		return
	}
	all, err := dir.ExclusionApprovers(ctx, tid)
	if err != nil {
		s.logger.Warn("scope exclusion approvers: list", "error", logger.SanitizeError(err))
		return
	}
	requesters := s.closingRequesters(ctx, tid, requesterScopes{}, exclusions)
	reach, full := make([]entryReach, len(exclusions)), make([]bool, len(exclusions))
	for i, e := range exclusions {
		reach[i], full[i] = exclusionReach(e), requesters[i].waits
	}
	able, err := s.approversOf(ctx, tid, reach, full, make([]bool, len(exclusions)), all)
	if err != nil {
		s.logger.Warn("scope exclusion approvers: data scope", "error", logger.SanitizeError(err))
		return
	}
	for i, e := range exclusions {
		able[i] = slices.DeleteFunc(slices.Clone(able[i]), func(a scopedom.Approver) bool { return a.UserID == e.CreatedBy() })
	}
	admins := s.adminSet(ctx, tid)
	for _, g := range groupByWhatTheyApprove(all, able) {
		theirs := make([]*scopedom.Exclusion, len(g.items))
		for k, i := range g.items {
			theirs[k] = exclusions[i]
		}
		n := exclusionsNotice(theirs)
		for _, a := range g.people {
			if !admins[a.UserID] {
				s.tellPerson(ctx, tid, a.UserID, n)
			}
		}
	}
}

// approverGroup is the people who can approve the same items.
type approverGroup struct {
	items  []int
	people []scopedom.Approver
}

// groupByWhatTheyApprove: able[i] are the people who can approve item i.
func groupByWhatTheyApprove(all []scopedom.Approver, able [][]scopedom.Approver) []*approverGroup {
	theirs := map[string][]int{}
	for i, people := range able {
		for _, a := range people {
			theirs[a.UserID] = append(theirs[a.UserID], i)
		}
	}
	var out []*approverGroup
	for _, a := range all {
		items := theirs[a.UserID]
		if len(items) == 0 {
			continue
		}
		at := slices.IndexFunc(out, func(g *approverGroup) bool { return slices.Equal(g.items, items) })
		if at < 0 {
			at, out = len(out), append(out, &approverGroup{items: items})
		}
		out[at].people = append(out[at].people, a)
	}
	return out
}

// waitingNotice is one notice in English and as a message code.
type waitingNotice struct {
	title, body string
	msg         *notificationdom.Message
}

func targetsNotice(ts []*scopedom.Target) waitingNotice {
	if len(ts) == 1 {
		return waitingNotice{"Scope entry awaiting your approval", requestBody(ts[0]), requestMessage("scope.awaiting_your_approval", ts[0])}
	}
	names, reasons := make([]string, len(ts)), make([]string, len(ts))
	for i, t := range ts {
		names[i], reasons[i] = t.Pattern(), t.Reason()
	}
	return listNotice(notifymsg.Count(len(ts))+" scope entries awaiting approval", "scope.bulk_awaiting_approval", names, commonReason(reasons))
}

// listNotice is a notice about a list. Without a reason its code ends in
// "_no_reason", whose text leaves the sentence out.
func listNotice(title, code string, names []string, reason string) waitingNotice {
	list := firstNames(names)
	if reason == "" {
		return waitingNotice{title, list + ".", notificationdom.Msg(code+"_no_reason", "count", len(names), "patterns", list)}
	}
	return waitingNotice{title, list + ". Reason: " + reason,
		notificationdom.Msg(code, "count", len(names), "patterns", list, "reason", reason)}
}

// commonReason is the reason all items share ("" when they differ).
func commonReason(reasons []string) string {
	for _, r := range reasons {
		if r != reasons[0] {
			return ""
		}
	}
	return strings.TrimSpace(reasons[0])
}

func exclusionsNotice(es []*scopedom.Exclusion) waitingNotice {
	names, reasons := make([]string, len(es)), make([]string, len(es))
	for i, e := range es {
		names[i], reasons[i] = e.Pattern(), e.Reason()
	}
	title, code := "Scope exclusion awaiting approval", "scope.exclusion_awaiting_approval"
	if len(es) > 1 {
		title, code = notifymsg.Count(len(es))+" scope exclusions awaiting approval", "scope.bulk_exclusions_awaiting_approval"
	}
	return listNotice(title, code, names, commonReason(reasons))
}

// firstNames lists up to ten patterns; the title says how many there are.
func firstNames(names []string) string {
	const shown = 10
	if len(names) > shown {
		return strings.Join(names[:shown], ", ") + ", …"
	}
	return strings.Join(names, ", ")
}

func (s *Service) targetsMailBody(ts []*scopedom.Target) string {
	if len(ts) == 1 {
		return s.approvalMailBody(ts[0])
	}
	names, reasons := make([]string, len(ts)), make([]string, len(ts))
	for i, t := range ts {
		names[i], reasons[i] = t.Pattern(), t.Reason()
	}
	why := ""
	if r := commonReason(reasons); r != "" {
		why = "\n<p>Reason: " + html.EscapeString(r) + "</p>"
	}
	link := html.EscapeString(weblink.Console(s.webBaseURL, scopePage, ts[0].TenantID().String()))
	return fmt.Sprintf(`<p>%s scope entries are waiting for your approval.</p>
<p><strong>%s</strong></p>%s
<p>They authorize nothing until approved. Review them: <a href="%s">%s</a> (sign-in required).</p>`,
		notifymsg.Count(len(ts)), html.EscapeString(firstNames(names)), why, link, link)
}

// adminSet are the administrators, who are told of every waiting change.
func (s *Service) adminSet(ctx context.Context, tenantID shared.ID) map[string]bool {
	out := map[string]bool{}
	if s.admins == nil {
		return out
	}
	ids, err := s.admins.ActiveAdminIDs(ctx, tenantID)
	if err != nil {
		return out
	}
	for _, id := range ids {
		out[id.String()] = true
	}
	return out
}

func (s *Service) tellPerson(ctx context.Context, tenantID shared.ID, userID string, n waitingNotice) {
	uid, err := shared.IDFromString(userID)
	if err != nil || s.inApp == nil {
		return
	}
	if err := s.inApp.Notify(ctx, notificationdom.NotificationParams{
		TenantID: tenantID, Audience: notificationdom.AudienceUser, AudienceID: &uid,
		NotificationType: notificationdom.TypeScopeChange, Title: n.title, Body: n.body, Message: n.msg, Severity: "high",
		ResourceType: "scope", URL: scopePage,
	}); err != nil {
		s.logger.Warn("scope approvers: in-app notification", "error", logger.SanitizeError(err))
	}
}
