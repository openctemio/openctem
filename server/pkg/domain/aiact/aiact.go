// Package aiact decides whether an AI agent working for a person may do
// something at once, must ask the person first, or may not do it at all, and
// where the person is asked (docs/specs/ai-acts.md). It only ever narrows: the permission check, the
// data scope and the rules of the act itself come first and stay in force.
package aiact

import (
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Way is what happens when an agent wants to do something.
type Way string

const (
	WayRun   Way = "run"   // at once
	WayAsk   Way = "ask"   // after the person confirmed the exact act on our page
	WayNever Way = "never" // only in the console
	// WayAskApp: after the person agreed inside the connected application.
	WayAskApp Way = "ask_app"
)

// stricter is the more careful of two ways: run, then ask inside the
// application, then ask on our page, then never. A value nobody knows counts as
// never.
func stricter(a, b Way) Way {
	rank := func(w Way) int {
		switch w {
		case WayRun:
			return 0
		case WayAskApp:
			return 1
		case WayAsk:
			return 2
		default:
			return 3
		}
	}
	if rank(a) >= rank(b) {
		if rank(a) == 3 {
			return WayNever
		}
		return a
	}
	return stricter(b, a)
}

// Strictest is the most careful of ways; never without one.
func Strictest(ways ...Way) Way {
	if len(ways) == 0 {
		return WayNever
	}
	out := WayRun
	for _, w := range ways {
		out = stricter(out, w)
	}
	return out
}

// Loosest is the least careful of ways; never without one.
func Loosest(ways ...Way) Way {
	out := WayNever
	for _, w := range ways {
		if w = Strictest(w); stricter(out, w) == out { // an unknown way is never
			out = w
		}
	}
	return out
}

// Mode is the one choice an organization makes.
type Mode string

const (
	// ModeNormal makes changes at once and asks only before what cannot be
	// undone or can widen what is scanned. It is what an organization that
	// chose nothing has.
	ModeNormal Mode = "normal"
	// ModeAskAll asks before every change.
	ModeAskAll Mode = "ask_all"
	// ModeReadOnly allows no change.
	ModeReadOnly Mode = "read_only"
)

// IsValid reports whether m is a known choice.
func (m Mode) IsValid() bool { return m == ModeNormal || m == ModeAskAll || m == ModeReadOnly }

// Group is a kind of work. Its strings are stored and part of the API.
type Group string

const (
	GroupReadFindings   Group = "read_findings"
	GroupReadAssets     Group = "read_assets"
	GroupReadScans      Group = "read_scans"
	GroupReadCompliance Group = "read_compliance"
	GroupReadPentest    Group = "read_pentest"
	GroupComment        Group = "comment"
	GroupTakeWork       Group = "take_work"
	GroupFix            Group = "fix"
	GroupRequest        Group = "request"
	GroupAssign         Group = "assign"
	GroupStatus         Group = "status"
	GroupTasks          Group = "tasks"
	GroupPentestDraft   Group = "pentest_draft"
	GroupPentestResult  Group = "pentest_result"
	GroupAssets         Group = "assets"
	GroupScans          Group = "scans"
	GroupBulk           Group = "bulk"
	GroupExport         Group = "export"
	GroupDelete         Group = "delete"
	GroupDecide         Group = "decide"
	GroupSecrets        Group = "secrets"
	GroupAdmin          Group = "admin"
)

type rule struct {
	reads bool
	way   Way // what we ship
	floor Way // what no setting goes below
	// given is work the person handed over before, on our page: that was the
	// confirmation, so it runs or not and never asks again.
	given bool
}

// rules are the shipped way and the floor of every group. A change runs at
// once unless the organization, or the person for one application, asks to
// be asked. Permanent deletion always asks: it cannot be undone.
var rules = map[Group]rule{ //nolint:gochecknoglobals // fixed table
	GroupReadFindings:   {reads: true, way: WayRun, floor: WayRun},
	GroupReadAssets:     {reads: true, way: WayRun, floor: WayRun},
	GroupReadScans:      {reads: true, way: WayRun, floor: WayRun},
	GroupReadCompliance: {reads: true, way: WayRun, floor: WayRun},
	GroupReadPentest:    {reads: true, way: WayRun, floor: WayRun},
	GroupComment:        {way: WayRun, floor: WayRun},
	GroupTakeWork:       {way: WayRun, floor: WayRun, given: true},
	GroupRequest:        {way: WayRun, floor: WayRun},
	GroupPentestDraft:   {way: WayRun, floor: WayRun},
	GroupAssign:         {way: WayRun, floor: WayRun},
	GroupFix:            {way: WayRun, floor: WayRun},
	GroupStatus:         {way: WayRun, floor: WayRun},
	GroupTasks:          {way: WayRun, floor: WayRun},
	GroupPentestResult:  {way: WayRun, floor: WayRun},
	GroupAssets:         {way: WayRun, floor: WayRun},
	GroupScans:          {way: WayRun, floor: WayRun},
	GroupBulk:           {way: WayRun, floor: WayRun},
	GroupExport:         {way: WayRun, floor: WayRun},
	GroupDelete:         {way: WayAsk, floor: WayAsk},
	GroupDecide:         {way: WayNever, floor: WayNever},
	GroupSecrets:        {way: WayNever, floor: WayNever},
	GroupAdmin:          {way: WayNever, floor: WayNever},
}

// GroupOf returns the group of a permission; false for one nobody placed.
func GroupOf(perm string) (Group, bool) {
	g, ok := groupOf[aiperm.Canonical(perm)]
	return g, ok
}

var groupOf = func() map[string]Group { //nolint:gochecknoglobals // index of the fixed table
	m := make(map[string]Group)
	for g, perms := range permissionsOf {
		for _, p := range perms {
			m[p] = g
		}
	}
	return m
}()

// ChangeRule is what an organization does with a change as a whole, for the
// pages that tell a person before they connect an application.
type ChangeRule string

const (
	// ChangesAtOnce: changes run at once, unless a kind of work is set
	// otherwise or the person asks to be asked.
	ChangesAtOnce ChangeRule = "at_once"
	// ChangesAsk: the organization asks before every change.
	ChangesAsk ChangeRule = "ask"
	// ChangesNever: applications may only read.
	ChangesNever ChangeRule = "read_only"
)

// ChangeRule is the rule of the organization's mode. A value this version does
// not know allows no changes.
func (s Settings) ChangeRule() ChangeRule {
	switch s.Mode {
	case "", ModeNormal:
		return ChangesAtOnce
	case ModeAskAll:
		return ChangesAsk
	default:
		return ChangesNever
	}
}

// Settings are the choices that count for one call. The zero value is an
// organization and a person who chose nothing, on a connection that may work.
type Settings struct {
	Mode Mode
	// Groups are the groups the organization set differently from its mode.
	Groups map[Group]Way
	// ConnectionReads is a connection its person allowed only to read.
	ConnectionReads bool
	// Change is how this connection's person wants changes confirmed. The zero
	// value, and a value this version does not know, is ChangeOnPage.
	Change ChangeMode
}

// Decide says how an agent may use a permission under the settings. also names
// further groups the act belongs to (many at once, sending out): the
// strictest of all counts. A permission or group nobody placed is WayNever.
// It states no facts about an act, so the change mode never makes its answer
// easier; a caller about to do something uses DecideAct.
func Decide(s Settings, perm string, also ...Group) Way {
	g, ok := GroupOf(perm)
	if !ok {
		return WayNever
	}
	return s.decide(perm, Facts{}, append([]Group{g}, also...))
}

// DecideAct is Decide for one act. f is what the caller knows about it. acts
// name its kinds of work. They can only make it stricter, with the one
// exception the table lists: a permission carried for a single act counts as
// that act, and only where acts names it.
func DecideAct(s Settings, perm string, f Facts, acts ...Group) Way {
	return s.decide(perm, f, KindsOf(perm, acts...))
}

// decide is the one decision: what the organization and the connection allow,
// and then, only for what would ask on our page, the connection's change mode.
func (s Settings) decide(perm string, f Facts, kinds []Group) Way {
	perm = aiperm.Canonical(perm) // the lists below name the current names
	if len(kinds) == 0 {
		return WayNever
	}
	way := WayRun
	for _, g := range kinds {
		way = stricter(way, s.wayOf(g))
	}
	// These can widen what is scanned, or are a kind no connection carries, so
	// no setting lets them run.
	if fixedList.permissions[perm] || notCarried[perm] {
		way = stricter(way, WayAsk)
	}
	if way != WayAsk {
		return way
	}
	// The fixed list comes before anything a person or a connection chose.
	if confirmedOnPage(perm, f, kinds) || s.organizationAsks(kinds) {
		return WayAsk
	}
	switch s.Change {
	case ChangeInApp:
		return WayAskApp
	case ChangeAtOnce:
		return WayRun
	default: // on our page, also for a value this version does not know
		return WayAsk
	}
}

// organizationAsks reports whether the organization chose to be asked, for
// every change or for one of these kinds. No connection changes that.
func (s Settings) organizationAsks(kinds []Group) bool {
	return s.Mode == ModeAskAll || slices.ContainsFunc(kinds, func(g Group) bool {
		return s.Groups[g] == WayAsk
	})
}

// KindsOf are the kinds of work of an act: its permission's own and acts.
// Empty for a permission nobody placed.
func KindsOf(perm string, acts ...Group) []Group {
	perm = aiperm.Canonical(perm)
	own, ok := GroupOf(perm)
	if !ok {
		return nil
	}
	if narrow, carried := carriedFor[perm]; carried && slices.Contains(acts, narrow) {
		own = narrow
	}
	out := []Group{own}
	for _, g := range acts {
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	return out
}

func (s Settings) wayOf(g Group) Way {
	r, ok := rules[g]
	if !ok {
		return WayNever
	}
	if !r.reads && s.ConnectionReads {
		return WayNever
	}
	way := r.way
	if !r.reads {
		switch s.Mode {
		case "", ModeNormal:
		case ModeAskAll:
			if !r.given {
				way = stricter(way, WayAsk)
			}
		default: // read only, and a mode this version does not know
			return WayNever
		}
	}
	if set, ok := s.Groups[g]; ok {
		way = set
		if way == WayAskApp { // no organization choice: not known, so never
			way = WayNever
		}
		if r.given && way == WayAsk { // nobody would be asked
			way = WayNever
		}
	}
	return stricter(way, r.floor)
}

// BlocksReading reports whether the settings keep a kind of reading from an
// agent. A change is not its answer: there Decide speaks.
func (s Settings) BlocksReading(perm string) bool {
	perm = aiperm.Canonical(perm)
	g, ok := GroupOf(perm)
	if narrow, carried := carriedFor[perm]; carried {
		g = narrow
	}
	return ok && rules[g].reads && s.wayOf(g) == WayNever
}

// Choice is one kind of work as the settings page shows it: what counts under
// each mode, and what an organization may set.
type Choice struct {
	Group   Group
	Reads   bool
	ByMode  map[Mode]Way
	Allowed []Way
}

// Choices describes the kinds of work of in that an organization may set, in
// a fixed order.
func Choices(in []Group) []Choice {
	out := []Choice{}
	for _, g := range order {
		r := rules[g]
		if !slices.Contains(in, g) || r.floor == WayNever {
			continue
		}
		c := Choice{Group: g, Reads: r.reads, ByMode: map[Mode]Way{}}
		for _, m := range []Mode{ModeNormal, ModeAskAll, ModeReadOnly} {
			c.ByMode[m] = Settings{Mode: m}.wayOf(g)
		}
		for _, w := range []Way{WayRun, WayAsk, WayNever} {
			if ValidateChoice("", map[string]string{string(g): string(w)}) == nil {
				c.Allowed = append(c.Allowed, w)
			}
		}
		out = append(out, c)
	}
	return out
}

// order is how the kinds of work are listed: reading first, then what is
// easy to take back, then what is not.
var order = []Group{ //nolint:gochecknoglobals // fixed list
	GroupReadFindings, GroupReadAssets, GroupReadScans, GroupReadCompliance, GroupReadPentest,
	GroupComment, GroupTakeWork, GroupRequest, GroupPentestDraft, GroupAssign, GroupFix, GroupStatus, GroupTasks, GroupPentestResult, GroupAssets,
	GroupScans, GroupBulk, GroupExport, GroupDelete, GroupDecide, GroupSecrets, GroupAdmin,
}

// ParseSettings reads the stored choice of an organization. Nothing stored is
// the default; what this version does not know stays in force as never.
func ParseSettings(mode string, groups map[string]string) Settings {
	s := Settings{Mode: Mode(mode)}
	if len(groups) > 0 {
		s.Groups = make(map[Group]Way, len(groups))
		for g, w := range groups {
			s.Groups[Group(g)] = Way(w)
		}
	}
	return s
}

// ValidateChoice checks a choice before it is stored: a known mode, groups an
// organization may set, and no way below a group's floor.
func ValidateChoice(mode string, groups map[string]string) error {
	if mode != "" && !Mode(mode).IsValid() {
		return fmt.Errorf("%w: mode must be normal, ask_all or read_only", shared.ErrValidation)
	}
	for g, w := range groups {
		r, ok := rules[Group(g)]
		if !ok || r.floor == WayNever {
			return fmt.Errorf("%w: %q is not a kind of work that can be set", shared.ErrValidation, g)
		}
		way := Way(w)
		if way != WayRun && way != WayAsk && way != WayNever {
			return fmt.Errorf("%w: %s must be run, ask or never", shared.ErrValidation, g)
		}
		if r.reads && way == WayAsk {
			return fmt.Errorf("%w: %s is reading: run or never", shared.ErrValidation, g)
		}
		if r.given && way == WayAsk {
			return fmt.Errorf("%w: %s was given by a person before: run or never", shared.ErrValidation, g)
		}
		if stricter(way, r.floor) != way {
			return fmt.Errorf("%w: %s always asks", shared.ErrValidation, g)
		}
	}
	return nil
}
