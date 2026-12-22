// Package campaign is the catalog of campaign kinds and types. A campaign is a
// bounded piece of work with a goal over a defined part of the estate, done by
// named people, that links work and records an outcome. Its kind decides what
// it produces; its type is a template inside the kind (default stage labels,
// report template, sign-off rule).
//
//   - Test: find and prove problems; the campaign owns the findings it writes
//     (pentest campaigns, table pentest_campaigns).
//   - Fix: get known problems fixed by a date; the campaign holds fix tasks,
//     never findings (remediation campaigns, table remediation_campaigns).
//
// Types are data, not code: the keys below are the contract (v1) stored in the
// type column of each kind's table, and extensions add types with Register.
//
// It is a leaf package (no domain imports) so that every campaign kind can use it.
//
// Design: docs/architecture/campaigns.md.
package campaign

import (
	"fmt"
	"slices"
	"sync"
)

// Kind is what a campaign produces and owns.
type Kind string

const (
	// KindTest finds and proves problems; it produces findings.
	KindTest Kind = "test"
	// KindFix gets known problems fixed; it holds tasks, never findings.
	KindFix Kind = "fix"
)

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool { return k == KindTest || k == KindFix }

// Stage is the kind-neutral step of a campaign, shown as one stage bar. Each
// kind maps its stored status onto these; labels per type are i18n keys.
type Stage string

const (
	StagePlan     Stage = "plan"
	StageWork     Stage = "work" // Test: testing; Fix: fixing
	StageReport   Stage = "report"
	StageVerify   Stage = "verify"
	StageFollowUp Stage = "follow_up"
	StageClosed   Stage = "closed"
	StageOnHold   Stage = "on_hold"
	StageCanceled Stage = "canceled"
)

// Type keys stored in the campaign tables (contract v1; never renamed).
const (
	TypePentest        = "pentest"
	TypeRedTeam        = "red_team"
	TypeBugBounty      = "bug_bounty"
	TypeVulnAssessment = "vuln_assessment"
	TypeCloudReview    = "cloud_review"
	TypeThirdParty     = "third_party"
	TypeDueDiligence   = "due_diligence"
	TypeAutomated      = "automated"

	TypeFix       = "fix"
	TypeEmergency = "emergency"
)

// Type is one campaign template.
type Type struct {
	// Key is the stored value (lower snake case, at most 32 characters).
	Key  string
	Kind Kind
	// LabelKey is the web i18n key of the type's name ("campaigns.type.<key>").
	LabelKey string
	// Stages are the stage bar steps for this type, in order.
	Stages []Stage
	// ReportTemplate is the default report type key ("" = none).
	ReportTemplate string
	// SignoffRoles are the roles whose sign-off the type asks for by default
	// (empty: no sign-off by default).
	SignoffRoles []string
}

// Report templates a type starts with.
const (
	reportTechnical   = "technical_report"
	reportExecutive   = "executive_summary"
	reportRemediation = "remediation_report"
)

var (
	testStages = []Stage{StagePlan, StageWork, StageReport, StageFollowUp, StageClosed}
	fixStages  = []Stage{StagePlan, StageWork, StageVerify, StageClosed}

	mu      sync.RWMutex
	catalog = map[string]Type{}
	order   []string
)

func init() {
	for _, t := range []Type{
		{Key: TypePentest, Kind: KindTest, Stages: testStages, ReportTemplate: reportTechnical, SignoffRoles: []string{"lead"}},
		{Key: TypeRedTeam, Kind: KindTest, Stages: testStages, ReportTemplate: reportTechnical, SignoffRoles: []string{"lead"}},
		{Key: TypeBugBounty, Kind: KindTest, Stages: testStages},
		{Key: TypeVulnAssessment, Kind: KindTest, Stages: testStages, ReportTemplate: reportTechnical},
		{Key: TypeCloudReview, Kind: KindTest, Stages: testStages, ReportTemplate: reportTechnical},
		{Key: TypeThirdParty, Kind: KindTest, Stages: testStages, ReportTemplate: reportExecutive},
		{Key: TypeDueDiligence, Kind: KindTest, Stages: testStages, ReportTemplate: reportExecutive},
		{Key: TypeAutomated, Kind: KindTest, Stages: testStages, ReportTemplate: reportTechnical},
		{Key: TypeFix, Kind: KindFix, Stages: fixStages, ReportTemplate: reportRemediation},
		{Key: TypeEmergency, Kind: KindFix, Stages: fixStages, ReportTemplate: reportRemediation},
	} {
		if err := Register(t); err != nil {
			panic(err)
		}
	}
}

// Register adds a type to the catalog (extensions add their own types). The
// key must be new, short lower snake case, and the kind known.
func Register(t Type) error {
	if !validKey(t.Key) {
		return fmt.Errorf("campaign: invalid type key %q", t.Key)
	}
	if !t.Kind.Valid() {
		return fmt.Errorf("campaign: type %q has unknown kind %q", t.Key, t.Kind)
	}
	if len(t.Stages) == 0 {
		return fmt.Errorf("campaign: type %q has no stages", t.Key)
	}
	if t.LabelKey == "" {
		t.LabelKey = "campaigns.type." + t.Key
	}
	mu.Lock()
	defer mu.Unlock()
	if _, dup := catalog[t.Key]; dup {
		return fmt.Errorf("campaign: type %q already registered", t.Key)
	}
	catalog[t.Key] = t
	order = append(order, t.Key)
	return nil
}

// Lookup returns the type for key.
func Lookup(key string) (Type, bool) {
	mu.RLock()
	defer mu.RUnlock()
	t, ok := catalog[key]
	return t, ok
}

// ValidFor reports whether key is a registered type of kind.
func ValidFor(kind Kind, key string) bool {
	t, ok := Lookup(key)
	return ok && t.Kind == kind
}

// Default is the type a campaign of kind gets when none is given.
func Default(kind Kind) string {
	if kind == KindFix {
		return TypeFix
	}
	return TypePentest
}

// Types returns the registered types, in registration order, optionally of one kind.
func Types(kind Kind) []Type {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Type, 0, len(order))
	for _, k := range order {
		t := catalog[k]
		if kind == "" || t.Kind == kind {
			t.Stages = slices.Clone(t.Stages)
			t.SignoffRoles = slices.Clone(t.SignoffRoles)
			out = append(out, t)
		}
	}
	return out
}

func validKey(k string) bool {
	if k == "" || len(k) > 32 {
		return false
	}
	for i, r := range k {
		switch {
		case r >= 'a' && r <= 'z':
		case r == '_' && i > 0:
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// TestStage maps a stored Test campaign status (pentest_campaigns.status) to
// its stage. Unknown values are StagePlan.
func TestStage(status string) Stage {
	switch status {
	case "in_progress":
		return StageWork
	case "reporting":
		return StageReport
	case "completed":
		return StageFollowUp
	case "archived":
		return StageClosed
	case "on_hold":
		return StageOnHold
	case "canceled":
		return StageCanceled
	default:
		return StagePlan
	}
}

// FixStage maps a stored Fix campaign status (remediation_campaigns.status)
// to its stage. Unknown values are StagePlan.
func FixStage(status string) Stage {
	switch status {
	case "active":
		return StageWork
	case "completed":
		return StageClosed
	case "canceled":
		return StageCanceled
	default:
		return StagePlan
	}
}

// Open reports whether a campaign in stage s is still being worked on.
func (s Stage) Open() bool {
	return s != StageClosed && s != StageCanceled
}

// AllStages lists every stage, in stage bar order, side states last.
func AllStages() []Stage {
	return []Stage{StagePlan, StageWork, StageReport, StageVerify, StageFollowUp, StageClosed, StageOnHold, StageCanceled}
}
