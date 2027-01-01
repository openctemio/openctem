// Package aiaccess is the list of who can use AI in an organization
// (docs/specs/ai-access-list.md). Whoever is not on it, directly or through a
// group, uses no AI, owners and administrators included. The list gives no right
// on a finding, an asset or a task: those are asked for as well.
package aiaccess

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Level is how far somebody may use AI. The higher one contains the lower.
type Level string

const (
	None Level = ""
	// Use: ask, large work, chat, an AI application of one's own.
	Use Level = "use"
	// Work: also, the AI takes what is assigned to the person.
	Work Level = "work"
)

// ParseLevel reads a level somebody can be given; None is no such level.
func ParseLevel(s string) (Level, error) {
	if l := Level(s); l == Use || l == Work {
		return l, nil
	}
	return None, fmt.Errorf("%w: the AI role is use or work", shared.ErrValidation)
}

// Covers reports whether l is enough for what needs need.
func (l Level) Covers(need Level) bool {
	switch need {
	case None:
		return true
	case Use:
		return l == Use || l == Work
	default:
		return l == need
	}
}

// Kind is what a line of the list is.
type Kind string

const (
	KindPerson Kind = "person"
	KindGroup  Kind = "group"
)

// Subject is a person or a group of the organization.
type Subject struct {
	Kind Kind
	ID   shared.ID
}

// Person is the subject of one person.
func Person(id shared.ID) Subject { return Subject{Kind: KindPerson, ID: id} }

// Group is the subject of one group.
func Group(id shared.ID) Subject { return Subject{Kind: KindGroup, ID: id} }

// MaxAtOnce bounds one change.
const MaxAtOnce = 1000

// Filter narrows the list.
type Filter struct {
	Search        string // words in the name or the e-mail address
	Kind          Kind   // empty: both
	Level         Level  // empty: both
	Limit, Offset int
}

// Way is one group through which a person is on the list.
type Way struct {
	Group shared.ID
	Name  string
	Level Level
}

// Entry is one line of the list. Active is false for a person who may not act
// now and for a group that is switched off: the line stays and gives nothing.
type Entry struct {
	Subject Subject
	Name    string
	Email   string // people
	Avatar  string // people
	Members int    // groups: people in it whose membership has not ended
	Active  bool
	Level   Level
	Through []Way // people: also through these groups
	// External: a person who belongs to another organization. Directory: a group
	// whose members come from the company directory.
	External, Directory bool
	AddedBy             string // the name; empty when nobody is known
	AddedAt             time.Time
	// GivesFindings: the role of the person lets them give findings to AI.
	GivesFindings bool
	// Roles are the roles of a person, those through a group included, without the
	// entry on this list itself. By name.
	Roles []Role
}

// Role names one role of a person.
type Role struct {
	ID         shared.ID
	Name, Slug string
	System     bool // built in
}

// NotListed is who could use AI for more and is not on the list. Total counts all
// of them, People are the first MaxAtOnce by name. Holders, when one role was
// asked for, is how many people who may act now hold it.
type NotListed struct {
	People         []Entry
	Total, Holders int
}

// Page is one page of the list. Total counts the lines the filter finds, People
// everybody of the organization who can use AI now, each once. Missing counts who
// could give findings to AI by their role and is not on the list.
type Page struct {
	Entries []Entry
	Total   int
	People  int
	Missing int
}

// Change is a subject whose level changed, and the level before.
type Change struct {
	Subject Subject
	Name    string
	Before  Level
}

// Held is how far somebody may use AI now. ByOwner: they are a service account,
// so Level is that of the person accountable for it.
type Held struct {
	Level   Level
	ByOwner bool
}

// Repository keeps the list. Every method is scoped to the tenant.
type Repository interface {
	// LevelOf is the highest level the person holds now, over every way. None
	// for who may not act: the membership or the account ended, or no other role.
	// A service account of the tenant counts by its owner, by the same rule and
	// only while both may act here; the account of an AI agent never does. An
	// error means unknown, never yes.
	LevelOf(ctx context.Context, tenant, person shared.ID) (Held, error)
	// Givers names up to three people who may change the list: owners and
	// administrators who may act now.
	Givers(ctx context.Context, tenant shared.ID) ([]string, error)
	List(ctx context.Context, tenant shared.ID, f Filter) (Page, error)
	// Lately is who used AI in the last 30 days, may be given it and cannot use it
	// now; who used it last comes first. At most MaxAtOnce.
	Lately(ctx context.Context, tenant shared.ID) ([]Entry, error)
	// NotListed is who may act now and is not on the list: whose role lets them
	// give findings to AI, or, with a role, everybody who holds that role.
	NotListed(ctx context.Context, tenant shared.ID, role *shared.ID) (NotListed, error)
	// Candidates are the people who may hold a level and the active groups, on the
	// list or not, that the search finds: groups first, then by name. total is how
	// many there are beyond limit.
	Candidates(ctx context.Context, tenant shared.ID, search string, limit int) (out []Entry, total int, err error)
	// Matching is everything the filter finds, at most one more than MaxAtOnce.
	Matching(ctx context.Context, tenant shared.ID, f Filter) ([]Subject, error)
	// WithoutAI lists, of these people and the members of these groups, who
	// waits for work of the AI and cannot use AI now.
	WithoutAI(ctx context.Context, tenant shared.ID, of []Subject) ([]shared.ID, error)
	// Set gives every subject exactly this level, None takes them off: all or
	// none. It returns those that changed. ErrNotFound when one is not of the
	// organization, or is given a level and may hold none. When by is neither an
	// owner nor an administrator at that moment, NotAllowedError for what is not
	// theirs to change; nil is the platform itself.
	Set(ctx context.Context, tenant shared.ID, by *shared.ID, level Level, who []Subject) ([]Change, error)
}
