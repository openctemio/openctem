package threatalert

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/advisory"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnevent"
)

// MaxAssets is how many affected assets one alert holds; an organization
// with more is planned on the first MaxAssets (confirmed and likely first).
const MaxAssets = 20000

// QueueItem is one organization and vulnerability waiting to be planned.
type QueueItem struct {
	TenantID shared.ID
	VulnID   string
}

// TenantState is one organization's delivery state.
type TenantState struct {
	TenantID          shared.ID
	Exists            bool
	BaselineAt        *time.Time
	BaselineDigestDue bool
	// LastDigestOn is the organization-local date of the last digest
	// (YYYY-MM-DD, "" when none).
	LastDigestOn string
	LastDigestAt *time.Time
	LastFoldAt   *time.Time
}

// DigestItem is one alert named in a digest.
type DigestItem struct {
	ID     shared.ID
	VulnID string
	Title  string
	Level  Level
	ETS    int
	InKEV  bool
	// Host counts within the reader's scope (HostCounts).
	Confirmed      int
	Likely         int
	Possible       int
	InternetFacing int
}

// HostCounts is the item's counts as one value.
func (it DigestItem) HostCounts() HostCounts {
	return HostCounts{Confirmed: it.Confirmed, Likely: it.Likely, Possible: it.Possible, InternetFacing: it.InternetFacing}
}

// Digest summarizes what changed since the last digest.
type Digest struct {
	Immediate int
	Digest    int
	Listed    int
	Resolved  int
	// Fixed counts the resolved alerts closed as fixed (ReasonFixed): the
	// only closes that are a fix.
	Fixed int
	KEV   int
	Top   []DigestItem
	// Exploited counts the open alerts whose CVE is in KEV (the baseline
	// digest's headline).
	Exploited int
}

// Empty reports whether there is nothing to say.
func (d Digest) Empty() bool { return d.Immediate+d.Digest+d.Listed+d.Resolved == 0 }

// Recipient is a member who asked for the e-mail digest.
type Recipient struct {
	UserID shared.ID
	Email  string
	// Frequency is daily or weekly.
	Frequency string
	Muted     bool
}

// PlannerStore is what the planner reads and writes.
type PlannerStore interface {
	PlannerCursor(ctx context.Context) (int64, error)
	SetPlannerCursor(ctx context.Context, id int64) error
	// EventsAfter returns up to limit events with an id above id, in id
	// order.
	EventsAfter(ctx context.Context, id int64, limit int) ([]vulnevent.Event, error)
	// TenantsAffectedBy maps each of the vulnerabilities to the
	// organizations with an open finding for it or a possibly affected asset
	// (product known, version unknown). One call answers a whole page of
	// events; a vulnerability that affects nobody has no key.
	TenantsAffectedBy(ctx context.Context, vulnIDs []string) (map[string][]shared.ID, error)
	Enqueue(ctx context.Context, items []QueueItem) error
	// Dequeue removes and returns up to limit queued items (oldest first).
	Dequeue(ctx context.Context, limit int) ([]QueueItem, error)
	// Vuln returns the public facts of a vulnerability (nil when unknown);
	// the last event is the newest one within the active window.
	Vuln(ctx context.Context, vulnID string, eventsSince time.Time) (*Vuln, error)
	// AffectedAssets lists the organization's affected assets: open
	// findings for the vulnerability (confirmed or likely) and assets
	// running a product the vulnerability names whose version is unknown
	// (possible), confirmed and likely first, at most MaxAssets+1 (one more
	// says the list is longer).
	AffectedAssets(ctx context.Context, tenantID shared.ID, vulnID string) ([]Asset, error)
	// PlannedAssets lists the assets the alert held when it was last
	// planned (id, name and match kind), so the planner can tell a new host
	// from one more service of a known host.
	PlannedAssets(ctx context.Context, tenantID, alertID shared.ID) ([]Asset, error)
	// AlertByVuln returns the organization's alert for the vulnerability
	// (nil when none).
	AlertByVuln(ctx context.Context, tenantID shared.ID, vulnID string) (*Alert, error)
	// SaveAlert inserts or updates the alert (by organization and
	// vulnerability), sets its id and replaces its assets, in one
	// transaction. An alert read before (non-zero id) is updated only when
	// it has not changed since (its updated_at); otherwise ErrStale, so a
	// triage decision made meanwhile is never overwritten.
	SaveAlert(ctx context.Context, a *Alert, assets []Asset) error
	// ResolveAlert closes an open alert that no longer affects any host,
	// with a.StateReason, and marks it for the digest. The hosts it held
	// stay (what it affected is never lost). Like SaveAlert it applies only
	// to the version read (a.UpdatedAt); otherwise ErrStale.
	ResolveAlert(ctx context.Context, a *Alert) error
	// HostCloseReasons says why each host the alert held left it, as reason
	// (CloseReasons) -> hosts, from the hosts' state and their findings'
	// closure.
	HostCloseReasons(ctx context.Context, tenantID, alertID shared.ID) (map[string]int, error)
	// ReconcileDue queues every open alert of up to limit organizations
	// whose alerts were last re-planned before due (or never), marks them
	// re-planned at at, and reports how many organizations and alerts.
	// Platform-wide: the planner's periodic re-plan.
	ReconcileDue(ctx context.Context, due, at time.Time, limit int) (tenants, queued int, err error)
	// CardsGrouping maps each of the vulnerability ids that a reviewed
	// advisory card groups to that card's id (the alert key).
	CardsGrouping(ctx context.Context, vulnIDs []string) (map[string]string, error)
	// ResolveGrouped resolves the organization's open alerts of the
	// vulnerabilities a card groups (ReasonGroupedIntoCard, the card id in
	// grouped_into_card; the person's note and the actor are kept, and the
	// change is marked for the digest) and reports how many.
	ResolveGrouped(ctx context.Context, tenantID shared.ID, cardID string, vulnIDs []string, at time.Time) (int, error)
	// GroupedInto lists the organizations' vulnerabilities whose alerts were
	// resolved as grouped into the card (to plan them on their own again
	// when the card is withdrawn).
	GroupedInto(ctx context.Context, cardID string) ([]QueueItem, error)
	// GroupedTriage is the strongest open triage state (acknowledged or
	// remediating; new when none) of the organization's alerts of the
	// vulnerabilities a card groups: the card's alert carries it on.
	GroupedTriage(ctx context.Context, tenantID shared.ID, vulnIDs []string) (State, error)
	// ResolveVuln resolves every open alert of a vulnerability (a rejection
	// upstream) and reports how many.
	ResolveVuln(ctx context.Context, vulnID, reason string, at time.Time) (int, error)
	// ResolveRejected resolves every open alert of a CVE whose record the
	// source has rejected or withdrawn, whatever order the rejection and the
	// alert were written in, and reports how many. The history stays: the
	// alert is resolved with a reason, never deleted.
	ResolveRejected(ctx context.Context, reason string, at time.Time) (int, error)
	// PendingImmediate lists the organization's open immediate alerts not
	// sent yet, highest score first.
	PendingImmediate(ctx context.Context, tenantID shared.ID) ([]*Alert, error)
	TenantsWithPendingImmediate(ctx context.Context, limit int) ([]shared.ID, error)
	// MarkNotified records that the alerts were sent at level (counted in
	// the hourly cap when counted is true).
	MarkNotified(ctx context.Context, tenantID shared.ID, ids []shared.ID, level Level, counted bool, at time.Time) error
	// SetHeld marks alerts held by quiet hours.
	SetHeld(ctx context.Context, tenantID shared.ID, ids []shared.ID) error
	// ImmediateSentSince counts the immediate messages sent since.
	ImmediateSentSince(ctx context.Context, tenantID shared.ID, since time.Time) (int, error)
	TenantState(ctx context.Context, tenantID shared.ID) (TenantState, error)
	SaveTenantState(ctx context.Context, st TenantState) error
	// TenantsWithoutBaseline lists organizations never planned (and those
	// whose baseline waits, re-checked hourly).
	TenantsWithoutBaseline(ctx context.Context, limit int) ([]shared.ID, error)
	// ActiveWindowVulns lists the vulnerabilities with an event since
	// eventsSince, or added to KEV since kevSince, that affect the
	// organization.
	ActiveWindowVulns(ctx context.Context, tenantID shared.ID, eventsSince, kevSince time.Time) ([]string, error)
	// ImmediateInScope returns those of the alerts that are immediate within
	// scope, with the facts of that scope, highest score first.
	ImmediateInScope(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, ids []shared.ID) ([]*Alert, error)
	// DigestTenants lists organizations with something for the digest.
	DigestTenants(ctx context.Context) ([]shared.ID, error)
	// DigestSummary summarizes the alerts that changed since, counted
	// within scope (nil: the whole organization).
	DigestSummary(ctx context.Context, tenantID shared.ID, since time.Time, scope *shared.DataScope) (Digest, error)
	// ClearDigest marks the pending digest content as sent.
	ClearDigest(ctx context.Context, tenantID shared.ID) error
	// DigestRecipients lists the active people who asked for the e-mail
	// digest and may read vulnerabilities.
	DigestRecipients(ctx context.Context, tenantID shared.ID) ([]Recipient, error)
}

// View is a tab of the alert list. A viewer finds each alert they see in
// exactly one of them.
type View string

// Views.
const (
	// ViewAffected: open, with a confirmed or likely host in scope.
	ViewAffected View = "affected"
	// ViewUnsure: open, with hosts in scope that run the product, none of a
	// known version.
	ViewUnsure View = "unsure"
	// ViewClosed: resolved or not affected.
	ViewClosed View = "closed"
)

// IsValid reports whether v is a view.
func (v View) IsValid() bool { return v == ViewAffected || v == ViewUnsure || v == ViewClosed }

// Holds reports whether an alert in state s can be in the view.
func (v View) Holds(s State) bool { return s.IsValid() && s.IsOpen() == (v != ViewClosed) }

// ListFilter narrows the alert list.
type ListFilter struct {
	// View keeps the alerts of one tab ("": every alert).
	View         View
	Level        Level
	States       []State
	Tier         Tier
	InternetOnly bool
	// KEVOnly keeps the alerts whose vulnerability is known exploited.
	KEVOnly bool
	Search  string
	Page    int
	PerPage int
}

// Summary counts the alerts a viewer sees. Affected, Unsure and Closed are the
// tabs, whatever tab is open; the other counts are the open alerts of the open
// view asked for (every open alert without one).
type Summary struct {
	Affected int `json:"affected"`
	Unsure   int `json:"unsure"`
	Closed   int `json:"closed"`

	Open int `json:"open"`
	// New counts the open alerts nobody triaged yet (state new).
	New            int `json:"new"`
	Immediate      int `json:"immediate"`
	Digest         int `json:"digest"`
	Listed         int `json:"listed"`
	KEV            int `json:"kev"`
	InternetFacing int `json:"internet_facing"`
}

// AssetView is one affected asset as a viewer sees it.
type AssetView struct {
	Asset
	// TenantID is the organization the asset belongs to.
	TenantID      shared.ID
	FindingStatus string
	TaskID        *shared.ID
}

// TimelineEntry is one public event of the alert's vulnerability.
type TimelineEntry struct {
	Kind     string
	At       time.Time
	SourceAt *time.Time
	Detail   map[string]any
}

// Detail is an alert with what a viewer may see of it.
type Detail struct {
	Alert Alert
	// Card is the advisory card when the alert is keyed by one.
	Card     *advisory.Card
	Vuln     Vuln
	Assets   []AssetView
	Timeline []TimelineEntry
	// AllInScope: every asset of the alert is in the viewer's scope.
	AllInScope bool
}

// ReadStore is what the alert API reads and writes. Every method takes
// the organization; scope narrows to the viewer (nil: unrestricted).
type ReadStore interface {
	List(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, f ListFilter) ([]Alert, int, Summary, error)
	Get(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, id shared.ID) (*Detail, error)
	// SetState records a triage decision.
	SetState(ctx context.Context, tenantID, id shared.ID, to State, reason, note string, by shared.ID, at time.Time, suppressedUntil *time.Time) error
}
