// Package ticketroute holds an organization's ticket routes: one ordered
// table, across every ticketing integration, that decides which tracker
// site, project and issue type receive an issue
// (docs/architecture/ticket-routing.md, RFC-160).
//
// A route is conditions -> destination + mode. The first enabled route of
// the issue's kind whose every condition matches wins. Routes decide
// **where**; the per-integration create policy decides **whether** an
// automatic create happens, and the outbound gate decides what may leave.
package ticketroute

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Limits (the handler and the editor show the same values).
const (
	MaxRoutes          = 200
	MaxValuesPerField  = 100
	MaxValueLength     = 200
	MaxNameLength      = 120
	MaxIssueTypeLength = 255
)

// Kind is the kind of issue a route places.
type Kind string

// KindFinding is a finding's own issue (a person's Create ticket, a
// workflow's create_ticket, the hold release job).
const KindFinding Kind = "finding"

// Mode is what a matching route allows.
type Mode string

const (
	// ModeSuggest: the route is the destination of a create that names no
	// destination (a person's Create ticket, a workflow, the release job).
	ModeSuggest Mode = "suggest"
	// ModeNever: findings this route matches are never sent automatically,
	// and a person must choose the destination explicitly.
	ModeNever Mode = "never"
)

var (
	kinds = []Kind{KindFinding}
	modes = []Mode{ModeSuggest, ModeNever}
)

// Errors of the create path. Both wrap shared.ErrValidation: the caller
// asked for something the organization's routes do not allow.
var (
	// ErrRouteNever: the finding matches a "never" route.
	ErrRouteNever = fmt.Errorf("%w: this finding matches a ticket route that never sends it automatically; choose a destination explicitly", shared.ErrValidation)
	// ErrRouteRestricted: the finding matches a route restricted to its own
	// destination and the request named another one.
	ErrRouteRestricted = fmt.Errorf("%w: this finding may only be sent to the destination of its ticket route", shared.ErrValidation)
	// ErrDestinationRemoved: the matched route's integration was deleted.
	// Never a fallback to another destination.
	ErrDestinationRemoved = fmt.Errorf("%w: the integration of the matching ticket route was removed; fix the route", shared.ErrValidation)
	// ErrRevisionConflict: the routes changed since the editor loaded them.
	ErrRevisionConflict = fmt.Errorf("%w: the ticket routes were changed by someone else; reload and try again", shared.ErrConflict)
)

// Conditions are the facts a route matches. Within a field the values are
// OR'd, across fields AND'd; an empty field matches anything. Values are
// compared case-insensitively.
type Conditions struct {
	Severity      []string `json:"severity,omitempty"`
	PriorityClass []string `json:"priority_class,omitempty"`
	// KEV: nil = any; true = only KEV findings; false = only non-KEV.
	KEV         *bool    `json:"kev,omitempty"`
	Source      []string `json:"source,omitempty"`
	FindingType []string `json:"finding_type,omitempty"`
	Tool        []string `json:"tool,omitempty"`
	CWE         []string `json:"cwe,omitempty"`
	Tag         []string `json:"tag,omitempty"`

	AssetScope       []string `json:"asset_scope,omitempty"`
	AssetCriticality []string `json:"asset_criticality,omitempty"`
	AssetType        []string `json:"asset_type,omitempty"`
	// AssetID: the finding's asset is one of these (a repository, a host).
	AssetID []string `json:"asset_id,omitempty"`
	// AssetGroupID: the finding's asset is a member of one of these groups.
	AssetGroupID []string `json:"asset_group_id,omitempty"`
	// OwnerGroupID: one of these teams owns the finding's asset.
	OwnerGroupID []string `json:"owner_group_id,omitempty"`
}

// Empty reports whether the conditions match everything.
func (c Conditions) Empty() bool {
	return c.KEV == nil && len(c.Severity)+len(c.PriorityClass)+len(c.Source)+len(c.FindingType)+
		len(c.Tool)+len(c.CWE)+len(c.Tag)+len(c.AssetScope)+len(c.AssetCriticality)+len(c.AssetType)+
		len(c.AssetID)+len(c.AssetGroupID)+len(c.OwnerGroupID) == 0
}

// Destination is where a matching route sends the issue.
type Destination struct {
	// IntegrationID is nil when the integration was deleted after the route
	// was saved (the route then refuses, never falls back).
	IntegrationID *shared.ID `json:"integration_id"`
	ProjectKey    string     `json:"project_key"`
	// IssueType overrides the integration's issue type of the kind; "" = the
	// integration's choice.
	IssueType string `json:"issue_type,omitempty"`
	// IssueTypeID is the id of IssueType in this project (a team-managed
	// project has its own ids); sent instead of the name when set.
	IssueTypeID string `json:"issue_type_id,omitempty"`
}

// Route is one row of the table.
type Route struct {
	ID          shared.ID   `json:"id"`
	Name        string      `json:"name"`
	Enabled     bool        `json:"enabled"`
	Kind        Kind        `json:"kind"`
	Conditions  Conditions  `json:"conditions"`
	Destination Destination `json:"destination"`
	Mode        Mode        `json:"mode"`
	// Restrict: a matching finding may go to this destination only; a
	// request naming another integration or project is refused.
	Restrict bool `json:"restrict"`
}

// Set is the organization's whole ordered table.
type Set struct {
	Routes []Route `json:"routes"`
	// Revision counts saves (0 = never saved: the integrations' own routing
	// still applies). A save names the revision it was edited from.
	Revision  int64      `json:"revision"`
	UpdatedAt time.Time  `json:"updated_at,omitzero"`
	UpdatedBy *shared.ID `json:"-"`
}

// Saved reports whether the organization saved a table. Until then the
// per-integration routing of config.ticketing applies unchanged.
func (s Set) Saved() bool { return s.Revision > 0 }

// Subject is what routes match: a finding and its asset.
type Subject struct {
	Severity      string
	PriorityClass string
	KEV           bool
	Source        string
	FindingType   string
	Tool          string
	CWE           []string
	Tags          []string
	Asset         AssetFacts
}

// AssetFacts are the routing facts of a finding's asset (zero: no asset).
type AssetFacts struct {
	ID          string
	Scope       string
	Criticality string
	Type        string
	GroupIDs    []string
	OwnerIDs    []string
}

// SubjectOf builds the finding part of a subject; the caller adds the asset.
func SubjectOf(f *vulnerability.Finding) Subject {
	s := Subject{
		Severity:    string(f.Severity()),
		KEV:         f.IsInKEV(),
		Source:      string(f.Source()),
		FindingType: string(f.FindingType()),
		Tool:        f.ToolName(),
		CWE:         f.CWEIDs(),
		Tags:        f.Tags(),
	}
	if c := f.PriorityClass(); c != nil {
		s.PriorityClass = string(*c)
	}
	return s
}

// Matches reports whether every condition holds for the subject.
func (c Conditions) Matches(s Subject) bool {
	if c.KEV != nil && *c.KEV != s.KEV {
		return false
	}
	return one(c.Severity, s.Severity) && one(c.PriorityClass, s.PriorityClass) &&
		one(c.Source, s.Source) && one(c.FindingType, s.FindingType) && one(c.Tool, s.Tool) &&
		overlap(c.CWE, s.CWE) && overlap(c.Tag, s.Tags) &&
		one(c.AssetScope, s.Asset.Scope) && one(c.AssetCriticality, s.Asset.Criticality) &&
		one(c.AssetType, s.Asset.Type) && one(c.AssetID, s.Asset.ID) &&
		overlap(c.AssetGroupID, s.Asset.GroupIDs) && overlap(c.OwnerGroupID, s.Asset.OwnerIDs)
}

func one(filter []string, v string) bool {
	if len(filter) == 0 {
		return true
	}
	v = strings.TrimSpace(v)
	for _, f := range filter {
		if strings.EqualFold(f, v) {
			return true
		}
	}
	return false
}

func overlap(filter, values []string) bool {
	if len(filter) == 0 {
		return true
	}
	for _, v := range values {
		if one(filter, v) {
			return true
		}
	}
	return false
}

// Match returns the first enabled route of the kind that matches, and its
// position (0-based) in the table.
func (s Set) Match(kind Kind, subj Subject) (Route, int, bool) {
	for i, r := range s.Routes {
		if r.Enabled && r.Kind == kind && r.Conditions.Matches(subj) {
			return r, i, true
		}
	}
	return Route{}, -1, false
}

// NeedsAsset reports whether any enabled route of the kind has an asset
// condition (the caller then loads the asset facts first).
func (s Set) NeedsAsset(kind Kind) bool {
	for _, r := range s.Routes {
		c := r.Conditions
		if r.Enabled && r.Kind == kind && len(c.AssetScope)+len(c.AssetCriticality)+len(c.AssetType)+
			len(c.AssetID)+len(c.AssetGroupID)+len(c.OwnerGroupID) > 0 {
			return true
		}
	}
	return false
}

var (
	projectKeyRe    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,49}$`)
	cweRe           = regexp.MustCompile(`^CWE-[0-9]{1,6}$`)
	issueTypeIDRe   = regexp.MustCompile(`^[0-9]{1,18}$`)
	priorityClasses = []string{"P0", "P1", "P2", "P3"}
	severities      = []string{"critical", "high", "medium", "low", "info", "none"}
)

// Normalize trims every value, upper-cases project keys, CWE ids and
// priority classes, lower-cases enum values and drops empty and duplicate
// values. Free-text values (tool, tag) keep their case: matching ignores it.
func (r Route) Normalize() Route {
	r.Name = strings.TrimSpace(r.Name)
	r.Kind = Kind(strings.ToLower(strings.TrimSpace(string(r.Kind))))
	r.Mode = Mode(strings.ToLower(strings.TrimSpace(string(r.Mode))))
	r.Destination.ProjectKey = strings.ToUpper(strings.TrimSpace(r.Destination.ProjectKey))
	r.Destination.IssueType = strings.TrimSpace(r.Destination.IssueType)
	r.Destination.IssueTypeID = strings.TrimSpace(r.Destination.IssueTypeID)
	c := &r.Conditions
	c.Severity = clean(c.Severity, strings.ToLower)
	c.PriorityClass = clean(c.PriorityClass, strings.ToUpper)
	c.Source = clean(c.Source, strings.ToLower)
	c.FindingType = clean(c.FindingType, strings.ToLower)
	c.Tool = clean(c.Tool, nil)
	c.CWE = clean(c.CWE, strings.ToUpper)
	c.Tag = clean(c.Tag, nil)
	c.AssetScope = clean(c.AssetScope, strings.ToLower)
	c.AssetCriticality = clean(c.AssetCriticality, strings.ToLower)
	c.AssetType = clean(c.AssetType, strings.ToLower)
	c.AssetID = clean(c.AssetID, strings.ToLower)
	c.AssetGroupID = clean(c.AssetGroupID, strings.ToLower)
	c.OwnerGroupID = clean(c.OwnerGroupID, strings.ToLower)
	return r
}

func clean(in []string, fold func(string) string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if fold != nil {
			v = fold(v)
		}
		if v == "" || seen[strings.ToLower(v)] {
			continue
		}
		seen[strings.ToLower(v)] = true
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Validate reports a shared.ErrValidation naming the first problem of a
// normalized route. n is its 1-based position, for the message.
func (r Route) Validate(n int) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: route %d: %s", shared.ErrValidation, n, fmt.Sprintf(format, a...))
	}
	if r.Name == "" || len([]rune(r.Name)) > MaxNameLength {
		return bad("a name of 1 to %d characters is required", MaxNameLength)
	}
	if !slices.Contains(kinds, r.Kind) {
		return bad("kind must be finding")
	}
	if !slices.Contains(modes, r.Mode) {
		return bad("mode must be suggest or never")
	}
	if r.Mode == ModeNever && r.Restrict {
		return bad("a never route has no destination to restrict to")
	}
	if r.Mode != ModeNever {
		if r.Destination.IntegrationID == nil || r.Destination.IntegrationID.IsZero() {
			return bad("choose an integration")
		}
		if !projectKeyRe.MatchString(r.Destination.ProjectKey) {
			return bad("choose a project")
		}
	}
	if len([]rune(r.Destination.IssueType)) > MaxIssueTypeLength {
		return bad("the issue type is too long")
	}
	if r.Destination.IssueTypeID != "" && (!issueTypeIDRe.MatchString(r.Destination.IssueTypeID) || r.Destination.IssueType == "") {
		return bad("an issue type id needs its issue type name and must be a number")
	}
	return r.Conditions.validate(bad)
}

func (c Conditions) validate(bad func(string, ...any) error) error {
	fields := []struct {
		name   string
		values []string
		ok     func(string) bool
	}{
		{"severity", c.Severity, func(v string) bool { return slices.Contains(severities, v) }},
		{"priority_class", c.PriorityClass, func(v string) bool { return slices.Contains(priorityClasses, v) }},
		{"source", c.Source, func(v string) bool { _, err := vulnerability.ParseFindingSource(v); return err == nil }},
		{"finding_type", c.FindingType, func(v string) bool { return vulnerability.FindingType(v).IsValid() }},
		{"tool", c.Tool, nil},
		{"cwe", c.CWE, cweRe.MatchString},
		{"tag", c.Tag, nil},
		{"asset_scope", c.AssetScope, func(v string) bool { return asset.Scope(v).IsValid() }},
		{"asset_criticality", c.AssetCriticality, func(v string) bool { return asset.Criticality(v).IsValid() }},
		{"asset_type", c.AssetType, func(v string) bool { return asset.AssetType(v).IsValid() }},
		{"asset_id", c.AssetID, isID},
		{"asset_group_id", c.AssetGroupID, isID},
		{"owner_group_id", c.OwnerGroupID, isID},
	}
	for _, f := range fields {
		if len(f.values) > MaxValuesPerField {
			return bad("%s has more than %d values", f.name, MaxValuesPerField)
		}
		for _, v := range f.values {
			if len(v) > MaxValueLength {
				return bad("a %s value is longer than %d characters", f.name, MaxValueLength)
			}
			if f.ok != nil && !f.ok(v) {
				return bad("%s: unknown value", f.name)
			}
		}
	}
	return nil
}

func isID(v string) bool {
	_, err := shared.IDFromString(v)
	return err == nil
}

// NormalizeAll normalizes and validates a whole table, giving new routes an
// id and refusing duplicate ids.
func NormalizeAll(routes []Route) ([]Route, error) {
	if len(routes) > MaxRoutes {
		return nil, fmt.Errorf("%w: at most %d ticket routes", shared.ErrValidation, MaxRoutes)
	}
	out := make([]Route, 0, len(routes))
	seen := make(map[shared.ID]bool, len(routes))
	for i, r := range routes {
		r = r.Normalize()
		if r.ID.IsZero() || seen[r.ID] {
			r.ID = shared.NewID()
		}
		seen[r.ID] = true
		if r.Mode == ModeNever {
			r.Destination = Destination{}
		}
		if err := r.Validate(i + 1); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// Repository stores the table and reads the asset facts routes match.
type Repository interface {
	// Get returns the tenant's table (Revision 0 and no routes when never
	// saved).
	Get(ctx context.Context, tenantID shared.ID) (Set, error)
	// Replace stores routes as the tenant's whole table when its revision is
	// still expected; ErrRevisionConflict otherwise.
	Replace(ctx context.Context, tenantID shared.ID, routes []Route, expected int64, by *shared.ID) (Set, error)
	// AssetFacts reads the routing facts of one of the tenant's assets.
	AssetFacts(ctx context.Context, tenantID, assetID shared.ID) (AssetFacts, error)
}

// IsRefusal reports whether err is a route refusal (never, restricted,
// removed destination).
func IsRefusal(err error) bool {
	return errors.Is(err, ErrRouteNever) || errors.Is(err, ErrRouteRestricted) || errors.Is(err, ErrDestinationRemoved)
}
