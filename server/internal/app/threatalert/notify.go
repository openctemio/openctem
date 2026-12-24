package threatalert

import (
	"context"
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/notifymsg"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// Console paths of the alerts.
const (
	alertsPath = "/emerging-threats"
	// maxDeliveryAssets bounds the asset ids an outbox entry carries for
	// the delivery resolver (private program routing).
	maxDeliveryAssets = 200
)

func alertPath(id shared.ID) string { return alertsPath + "/" + id.String() }

// flush sends the organization's pending immediate alerts: held during
// quiet hours unless at or above the override score, one bundle when the
// window ends, at most MaxImmediatePerHour messages an hour and one "N more"
// message for the rest (at most one an hour; until then they wait).
func (p *Planner) flush(ctx context.Context, rs *runState, tenantID shared.ID) (int, error) {
	pol := p.policyOf(ctx, rs, tenantID)
	if !pol.active {
		return 0, nil
	}
	pending, err := p.store.PendingImmediate(ctx, tenantID)
	if err != nil || len(pending) == 0 {
		return 0, err
	}
	now := p.now()
	local := now.In(pol.loc)
	var send []*threatalert.Alert
	var hold []shared.ID
	if pol.settings.InQuietHours(local.Hour()) {
		for _, a := range pending {
			if a.ETS >= pol.settings.QuietOverride {
				send = append(send, a)
			} else if !a.Held {
				hold = append(hold, a.ID)
			}
		}
		if err := p.store.SetHeld(ctx, tenantID, hold); err != nil {
			return 0, err
		}
	} else {
		send = pending
		held := 0
		for _, a := range pending {
			if a.Held {
				held++
			}
		}
		if held > 0 && len(pending) > 1 {
			// The end of quiet hours: everything held goes as one bundle.
			p.sendSummary(ctx, pol, tenantID, pending, true)
			return 1, p.store.MarkNotified(ctx, tenantID, ids(pending), threatalert.LevelImmediate, true, now)
		}
	}
	if len(send) == 0 {
		return 0, nil
	}
	sentLastHour, err := p.store.ImmediateSentSince(ctx, tenantID, now.Add(-time.Hour))
	if err != nil {
		return 0, err
	}
	room := max(0, MaxImmediatePerHour-sentLastHour)
	individual := send[:min(room, len(send))]
	rest := send[len(individual):]
	for _, a := range individual {
		p.sendImmediate(ctx, pol, a)
	}
	if err := p.store.MarkNotified(ctx, tenantID, ids(individual), threatalert.LevelImmediate, true, now); err != nil {
		return len(individual), err
	}
	sent := len(individual)
	if len(rest) == 0 {
		return sent, nil
	}
	state, err := p.store.TenantState(ctx, tenantID)
	if err != nil {
		return sent, err
	}
	if foldedThisHour(state.LastFoldAt, now) {
		return sent, nil // the rest waits for the next hour
	}
	p.sendSummary(ctx, pol, tenantID, rest, false)
	state.LastFoldAt = &now
	if err := p.store.SaveTenantState(ctx, state); err != nil {
		return sent, err
	}
	return sent + 1, p.store.MarkNotified(ctx, tenantID, ids(rest), threatalert.LevelImmediate, false, now)
}

// foldedThisHour reports whether the last summary is less than an hour old. One
// stamped in the future (the clock ran ahead and was set back) does not count.
func foldedThisHour(last *time.Time, now time.Time) bool {
	return last != nil && !shared.StampedInFuture(*last, now) && now.Sub(*last) < time.Hour
}

func ids(as []*threatalert.Alert) []shared.ID {
	out := make([]shared.ID, 0, len(as))
	for _, a := range as {
		out = append(out, a.ID)
	}
	return out
}

// whyNow is the alert's reason in one line (public facts).
// exploitationWords says, in plain words, the reviewed advisory card
// evidence behind the exploitation points (KEV and EPSS are named on their
// own).
var exploitationWords = map[string]string{
	threatalert.BasisVendorConfirmed: "exploitation confirmed by the vendor",
	threatalert.BasisInTheWild:       "exploited in the wild",
	threatalert.BasisWeaponised:      "a weaponised exploit is public",
	threatalert.BasisPoCPublic:       "a proof of concept is public",
	threatalert.BasisSSVCActive:      "exploited (CISA SSVC)",
}

func whyNow(a *threatalert.Alert) string {
	var parts []string
	if a.InKEV {
		s := "in the CISA KEV catalog"
		if a.KEVRansomware {
			s += " (known ransomware use)"
		}
		parts = append(parts, s)
	}
	if w := exploitationWords[a.Breakdown.ExploitationBasis]; w != "" {
		parts = append(parts, w)
	}
	if a.EPSS != nil && *a.EPSS >= 0.1 {
		parts = append(parts, fmt.Sprintf("EPSS %.2f", *a.EPSS))
	}
	if a.Severity != "" {
		parts = append(parts, "severity "+a.Severity)
	}
	if len(parts) == 0 {
		return "newly published"
	}
	return strings.Join(parts, ", ")
}

// affects is the alert's reach in one line: host counts in the console's
// words (a host that serves several ports is one), and names only when the
// organization turned them on.
func (p *Planner) affects(ctx context.Context, pol *policy, a *threatalert.Alert) string {
	s := a.HostCounts().Sentence()
	if !pol.settings.AssetNamesInMessages {
		return s
	}
	assets, err := p.store.AffectedAssets(ctx, a.TenantID, a.VulnID)
	if err != nil || len(assets) == 0 {
		return s
	}
	names := threatalert.HostNames(assets, tenant.MaxEmergingAssetNames)
	if len(names) == 0 {
		return s
	}
	return s + ". Hosts: " + strings.Join(names, ", ")
}

func deliveryAssets(ctx context.Context, p *Planner, a *threatalert.Alert) []map[string]any {
	assets, err := p.store.AffectedAssets(ctx, a.TenantID, a.VulnID)
	if err != nil {
		return nil
	}
	out := make([]map[string]any, 0, min(len(assets), maxDeliveryAssets))
	for _, x := range assets {
		if len(out) == maxDeliveryAssets {
			break
		}
		out = append(out, map[string]any{"id": x.AssetID.String()})
	}
	return out
}

func (p *Planner) sendImmediate(ctx context.Context, pol *policy, a *threatalert.Alert) {
	title := "[Urgent] " + a.Title
	body := "Why now: " + whyNow(a) + "\nAffects you: " + p.affects(ctx, pol, a) +
		fmt.Sprintf("\nEmerging threat score: %d", a.ETS)
	if a.Tier == threatalert.TierPossible {
		body += "\nThe version is unknown on these hosts: confirm before you patch."
	}
	if p.outbox != nil {
		params := outbox.EnqueueParams{
			TenantID: a.TenantID, EventType: string(integration.EventTypeEmergingThreat), AggregateType: "emerging_threat",
			Title: title, Body: body, Severity: "critical", URL: alertPath(a.ID),
			Metadata: map[string]any{"schema": "emerging_threat.v1", "vuln_id": a.VulnID, "level": string(a.Level),
				"tier": string(a.Tier), "ets": a.ETS, "in_kev": a.InKEV, "confirmed": a.Confirmed, "likely": a.Likely, "possible": a.Possible,
				"internet_facing": a.InternetFacing, "assets": deliveryAssets(ctx, p, a)},
		}
		if u, err := uuid.Parse(a.ID.String()); err == nil {
			params.AggregateID = &u
		}
		if err := p.outbox.Enqueue(ctx, params); err != nil {
			p.logger.Warn("emerging threat not enqueued", "tenant_id", a.TenantID.String(), "error", logger.SanitizeError(err))
		}
	}
	p.notifyAdmins(ctx, a.TenantID, notificationdom.TypeEmergingThreat, notificationdom.SeverityCritical, alertPath(a.ID),
		func(scope *shared.DataScope) (notice, error) {
			mine, err := p.within(ctx, scope, a.TenantID, []*threatalert.Alert{a})
			if err != nil || len(mine) == 0 {
				return notice{}, err
			}
			return urgentNotice(mine[0]), nil
		})
}

// notice is one console notice; an empty title means that the reader gets
// none.
type notice struct {
	title, body string
	msg         *notificationdom.Message
}

func urgentNotice(a *threatalert.Alert) notice {
	return notice{title: "[Urgent] " + a.Title,
		body: "Why now: " + whyNow(a) + ". Affects you: " + a.HostCounts().Sentence() + ".",
		msg: notificationdom.Msg("threat.urgent", "title", a.Title,
			"why", whyMessage(a), "hosts", hostsMessage(a.HostCounts()))}
}

// within is what a person with scope is told of urgent alerts: those that are
// urgent within it, with its counts (nil scope: all of them, as they are).
func (p *Planner) within(ctx context.Context, scope *shared.DataScope, tenantID shared.ID, alerts []*threatalert.Alert) ([]*threatalert.Alert, error) {
	if scope == nil {
		return alerts, nil
	}
	return p.store.ImmediateInScope(ctx, tenantID, scope, ids(alerts))
}

// sendSummary sends one message for several urgent alerts: the hourly
// overflow, or what quiet hours held.
func (p *Planner) sendSummary(ctx context.Context, pol *policy, tenantID shared.ID, alerts []*threatalert.Alert, quiet bool) {
	_ = pol
	n := summaryNotice(alerts, quiet)
	url := alertsPath + "?level=immediate"
	if p.outbox != nil {
		if err := p.outbox.Enqueue(ctx, outbox.EnqueueParams{
			TenantID: tenantID, EventType: string(integration.EventTypeEmergingThreat), AggregateType: "emerging_threat",
			Title: n.title, Body: n.body, Severity: "critical", URL: url,
			Metadata: map[string]any{"schema": "emerging_threat.v1", "summary": true, "alerts": len(alerts)},
		}); err != nil {
			p.logger.Warn("emerging threat summary not enqueued", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
	}
	p.notifyAdmins(ctx, tenantID, notificationdom.TypeEmergingThreat, notificationdom.SeverityCritical, url,
		func(scope *shared.DataScope) (notice, error) {
			mine, err := p.within(ctx, scope, tenantID, alerts)
			if err != nil || len(mine) == 0 {
				return notice{}, err
			}
			return summaryNotice(mine, quiet), nil
		})
}

func summaryNotice(alerts []*threatalert.Alert, quiet bool) notice {
	title := "[Urgent] " + notifymsg.Count(len(alerts)) + " more emerging threats affect your hosts"
	code := "threat.summary_overflow"
	if quiet {
		title = "[Urgent] " + notifymsg.Count(len(alerts)) + " emerging threats held during quiet hours"
		code = "threat.summary_quiet"
	}
	lines := make([]string, 0, 10)
	items := make([]*notificationdom.Message, 0, 10)
	more := 0
	for i, a := range alerts {
		if i == 10 {
			lines = append(lines, "and "+notifymsg.Count(len(alerts)-10)+" more")
			more = len(alerts) - 10
			break
		}
		items = append(items, notificationdom.Msg("threat.item", "vuln", threatalert.PlainText(a.VulnID, 64),
			"score", a.ETS, "hosts", hostsMessage(a.HostCounts())))
		lines = append(lines, fmt.Sprintf("%s (score %d, %s)", threatalert.PlainText(a.VulnID, 64), a.ETS, a.HostCounts().Sentence()))
	}
	return notice{title: title, body: strings.Join(lines, "\n"), msg: notificationdom.Lines(code, items, "count", len(alerts), "more", more)}
}

// notifyAdmins sends each active administrator the notice render gives for
// their data scope. Without a scope resolver, or when a scope or its facts
// cannot be read, that person gets no notice; the channel message still goes
// out.
func (p *Planner) notifyAdmins(ctx context.Context, tenantID shared.ID, kind, severity, url string, render func(*shared.DataScope) (notice, error)) {
	if p.inApp == nil || p.admins == nil || p.scopes == nil {
		return
	}
	admins, err := p.admins.ActiveAdminIDs(ctx, tenantID)
	if err != nil {
		p.logger.Warn("emerging threat: list admins", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return
	}
	for _, id := range admins {
		uid := id
		var n notice
		scope, err := p.scopes.ForUser(ctx, tenantID, uid)
		if err == nil {
			n, err = render(scope)
		}
		if err != nil {
			p.logger.Warn("emerging threat: notice not made", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
			continue
		}
		if n.title == "" {
			continue
		}
		if err := p.inApp.Notify(ctx, notificationdom.NotificationParams{
			TenantID: tenantID, Audience: notificationdom.AudienceUser, AudienceID: &uid,
			NotificationType: kind, Severity: severity, Title: n.title, Body: n.body, Message: n.msg, ResourceType: "emerging_threat", URL: url,
		}); err != nil {
			p.logger.Warn("emerging threat: notify admin", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
	}
}

// digests sends each organization's daily digest at its local digest hour,
// once a day, when something changed (or the baseline is due).
func (p *Planner) digests(ctx context.Context, rs *runState) (int, error) {
	tenants, err := p.store.DigestTenants(ctx)
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, id := range tenants {
		ok, err := p.digest(ctx, rs, id)
		if err != nil {
			p.logger.Warn("emerging threat digest not sent", "tenant_id", id.String(), "error", err)
			continue
		}
		if ok {
			sent++
		}
	}
	return sent, nil
}

func (p *Planner) digest(ctx context.Context, rs *runState, tenantID shared.ID) (bool, error) {
	pol := p.policyOf(ctx, rs, tenantID)
	if !pol.active {
		return false, nil
	}
	now := p.now()
	local := now.In(pol.loc)
	today := local.Format(time.DateOnly)
	state, err := p.store.TenantState(ctx, tenantID)
	if err != nil {
		return false, err
	}
	if state.LastDigestOn == today || local.Hour() < *pol.settings.DigestHour {
		return false, nil
	}
	since := now.Add(-24 * time.Hour)
	if state.LastDigestAt != nil {
		since = *state.LastDigestAt
	}
	d, err := p.store.DigestSummary(ctx, tenantID, since, nil)
	if err != nil {
		return false, err
	}
	baseline := state.BaselineDigestDue
	if !d.Empty() || baseline {
		title, body := digestText(d, baseline)
		if p.outbox != nil {
			if err := p.outbox.Enqueue(ctx, outbox.EnqueueParams{
				TenantID: tenantID, EventType: string(integration.EventTypeEmergingThreatDigest), AggregateType: "emerging_threat",
				Title: title, Body: body, Severity: "info", URL: alertsPath,
				Metadata: map[string]any{"schema": "emerging_threat_digest.v1", "immediate": d.Immediate, "digest": d.Digest,
					"listed": d.Listed, "resolved": d.Resolved, "fixed": d.Fixed, "kev": d.KEV, "baseline": baseline},
			}); err != nil {
				p.logger.Warn("emerging threat digest not enqueued", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
			}
		}
		p.notifyAdmins(ctx, tenantID, notificationdom.TypeEmergingThreatDigest, notificationdom.SeverityLow, alertsPath,
			func(scope *shared.DataScope) (notice, error) {
				mine := d
				if scope != nil {
					var err error
					if mine, err = p.store.DigestSummary(ctx, tenantID, since, scope); err != nil || nothingToSay(mine, baseline) {
						return notice{}, err
					}
				}
				title, body := digestText(mine, baseline)
				return notice{title: title, body: body, msg: digestMessage(mine, baseline)}, nil
			})
		p.mailDigests(ctx, tenantID, local, since, baseline)
	}
	if err := p.store.ClearDigest(ctx, tenantID); err != nil {
		return false, err
	}
	state.LastDigestOn, state.LastDigestAt, state.BaselineDigestDue = today, &now, false
	return !d.Empty() || baseline, p.store.SaveTenantState(ctx, state)
}

// nothingToSay reports whether a person's digest holds nothing.
func nothingToSay(d threatalert.Digest, baseline bool) bool {
	return d.Empty() && (!baseline || d.Exploited == 0)
}

// digestText is the digest's title and body: counts and vulnerability ids,
// no asset names (the digest reaches external channels).
func digestText(d threatalert.Digest, baseline bool) (string, string) {
	if baseline {
		title := "Emerging threats: " + notifymsg.Counted(d.Exploited, "actively exploited vulnerability", "actively exploited vulnerabilities") + " " + affectVerb(d.Exploited) + " your hosts today"
		return title, title + ". From now on you are told only about new ones. Open the list to see them."
	}
	title := fmt.Sprintf("Emerging threats: %s urgent, %s new to review", notifymsg.Count(d.Immediate), notifymsg.Count(d.Digest))
	var b strings.Builder
	fmt.Fprintf(&b, "Since the last digest: %s urgent, %s to review, %s listed only, %s closed (%s fixed). %s in the CISA KEV catalog.",
		notifymsg.Count(d.Immediate), notifymsg.Count(d.Digest), notifymsg.Count(d.Listed), notifymsg.Count(d.Resolved),
		notifymsg.Count(d.Fixed), kevCount(d.KEV))
	if len(d.Top) > 0 {
		b.WriteString("\nTop by score:")
		for _, it := range d.Top {
			fmt.Fprintf(&b, "\n%s (score %d, %s)", threatalert.PlainText(it.VulnID, 64), it.ETS, it.HostCounts().Sentence())
		}
	}
	return title, b.String()
}

// mailDigests e-mails each member who asked for the digest, counted within
// their data scope; weekly members get it on Mondays, covering seven days.
func (p *Planner) mailDigests(ctx context.Context, tenantID shared.ID, local time.Time, since time.Time, baseline bool) {
	if p.mail == nil || p.scopes == nil {
		// No scope resolver: no e-mail (fail closed; an unresolved scope
		// would count every asset of the organization).
		return
	}
	recipients, err := p.store.DigestRecipients(ctx, tenantID)
	if err != nil {
		p.logger.Warn("emerging threat digest: recipients", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return
	}
	for _, rc := range recipients {
		if rc.Muted {
			continue
		}
		from := since
		if rc.Frequency == "weekly" {
			if local.Weekday() != time.Monday {
				continue
			}
			from = p.now().Add(-7 * 24 * time.Hour)
		}
		scope, err := p.scopes.ForUser(ctx, tenantID, rc.UserID)
		if err != nil {
			continue // fail closed: no scope, no mail
		}
		d, err := p.store.DigestSummary(ctx, tenantID, from, scope)
		if err != nil || nothingToSay(d, baseline) {
			continue
		}
		title, _ := digestText(d, baseline)
		p.mail.SendEmergingThreatMail(ctx, tenantID.String(), []string{rc.Email}, "[Emerging threats] "+title, p.digestMail(tenantID, d, baseline))
	}
}

func (p *Planner) digestMail(tenantID shared.ID, d threatalert.Digest, baseline bool) string {
	link := html.EscapeString(weblink.Console(p.webBase, alertsPath, tenantID.String()))
	var b strings.Builder
	if baseline {
		fmt.Fprintf(&b, "<p>%d actively exploited vulnerabilities affect hosts you can see today. From now on you are told only about new ones.</p>", d.Exploited)
	} else {
		fmt.Fprintf(&b, "<p>Since the last digest: %d urgent, %d to review, %d listed only, %d closed (%d fixed); %d in the CISA KEV catalog.</p>",
			d.Immediate, d.Digest, d.Listed, d.Resolved, d.Fixed, d.KEV)
	}
	if len(d.Top) > 0 {
		b.WriteString("<ul>")
		for _, it := range d.Top {
			fmt.Fprintf(&b, "<li>%s: score %d, %s</li>",
				html.EscapeString(threatalert.PlainText(it.Title, 200)), it.ETS, html.EscapeString(it.HostCounts().Sentence()))
		}
		b.WriteString("</ul>")
	}
	fmt.Fprintf(&b, `<p>Open the list: <a href="%s">%s</a> (sign-in required). To stop this e-mail, set the e-mail digest to none or mute "Emerging threats daily digest" in your notification settings.</p>`, link, link)
	return b.String()
}

// hostsMessage is the reach of an alert as counts: the web words the sentence
// (a host that serves several ports is one) in the reader's language.
func hostsMessage(c threatalert.HostCounts) *notificationdom.Message {
	if c.Total() == 0 {
		return notificationdom.Msg("threat.hosts_none")
	}
	return notificationdom.Msg("threat.hosts", "total", c.Total(), "confirmed", c.Confirmed, "likely", c.Likely,
		"possible", c.Possible, "internet_facing", c.InternetFacing)
}

// whyMessage is whyNow as one coded line per reason (the web joins them with
// commas): KEV (with or without known ransomware use), the exploitation
// evidence, a notable EPSS score and the severity; "newly published" when
// there is none.
func whyMessage(a *threatalert.Alert) *notificationdom.Message {
	var parts []*notificationdom.Message
	if a.InKEV {
		code := "threat.why.kev"
		if a.KEVRansomware {
			code = "threat.why.kev_ransomware"
		}
		parts = append(parts, notificationdom.Msg(code))
	}
	if exploitationWords[a.Breakdown.ExploitationBasis] != "" {
		parts = append(parts, notificationdom.Msg("threat.exploitation."+a.Breakdown.ExploitationBasis))
	}
	if a.EPSS != nil && *a.EPSS >= 0.1 {
		parts = append(parts, notificationdom.Msg("threat.why.epss", "epss", fmt.Sprintf("%.2f", *a.EPSS)))
	}
	if a.Severity != "" {
		parts = append(parts, notificationdom.Msg("threat.why.severity", "severity", a.Severity))
	}
	if len(parts) == 0 {
		parts = append(parts, notificationdom.Msg("threat.why.new"))
	}
	items := make([]notificationdom.Message, 0, len(parts))
	for _, p := range parts {
		items = append(items, *p)
	}
	return notificationdom.Msg("threat.why", "parts", items)
}

// digestMessage is digestText as a message code: the counts, and one line per
// top item.
func digestMessage(d threatalert.Digest, baseline bool) *notificationdom.Message {
	if baseline {
		return notificationdom.Msg("threat.digest_baseline", "count", d.Exploited)
	}
	items := make([]*notificationdom.Message, 0, len(d.Top))
	for _, it := range d.Top {
		items = append(items, notificationdom.Msg("threat.item", "vuln", threatalert.PlainText(it.VulnID, 64),
			"score", it.ETS, "hosts", hostsMessage(it.HostCounts())))
	}
	return notificationdom.Lines("threat.digest", items, "urgent", d.Immediate, "review", d.Digest,
		"listed", d.Listed, "resolved", d.Resolved, "fixed", d.Fixed, "kev", d.KEV)
}

// affectVerb agrees "affect" with a count.
func affectVerb(n int) string {
	if n == 1 {
		return "affects"
	}
	return "affect"
}

// kevCount is "1 is" or "1,200 are", for "... in the CISA KEV catalog".
func kevCount(n int) string {
	if n == 1 {
		return "1 is"
	}
	return notifymsg.Count(n) + " are"
}
