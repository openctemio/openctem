package aianalysis

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AttestationPeriod is how long an owner's attestation lasts: past it the
// AI agent pauses until an owner attests again.
const AttestationPeriod = 90 * 24 * time.Hour

// Errors.
var (
	ErrAIAgentNotFound = fmt.Errorf("%w: AI agent not found", shared.ErrNotFound)
	ErrRunNotFound     = fmt.Errorf("%w: AI run not found", shared.ErrNotFound)
	// ErrRunInFlight: a run of this use case for this subject is live.
	ErrRunInFlight = fmt.Errorf("%w: an AI run for this subject is already in progress", shared.ErrConflict)
	// ErrAIAgentOnIt: an AI agent a person connected works on this subject now.
	ErrAIAgentOnIt = fmt.Errorf("%w: an AI agent is working on this subject", shared.ErrConflict)
	// ErrOwnerRequired: an AI agent keeps at least one accountable owner.
	ErrOwnerRequired = fmt.Errorf("%w: an AI agent needs at least one accountable owner", shared.ErrValidation)
	// ErrNotAllowed: the AI agent's effective permissions do not allow the
	// action, or the subject is outside its scope.
	ErrNotAllowed = fmt.Errorf("%w: the AI agent may not do this", shared.ErrForbidden)
)

// PausedError says why an AI agent does not run now.
type PausedError struct{ Reason PauseReason }

func (e *PausedError) Error() string { return "the AI agent is paused: " + string(e.Reason) }

// Is matches shared.ErrConflict (the request is fine, the AI agent's state is not).
func (e *PausedError) Is(target error) bool { return target == shared.ErrConflict }

// Role is what an AI agent is for. It names the work, not the permissions
// (the preset and the owners' ceiling set those).
type Role string

const (
	RoleAnalyst    Role = "analyst"
	RoleRemediator Role = "remediator"
	RoleReporter   Role = "reporter"
	RoleHunter     Role = "hunter"
	RoleRouter     Role = "router"
)

// DefaultRole is the role of an AI agent created without one.
const DefaultRole = RoleAnalyst

// ParseRole validates a role; an empty value is the default role.
func ParseRole(s string) (Role, error) {
	if s == "" {
		return DefaultRole, nil
	}
	switch Role(s) {
	case RoleAnalyst, RoleRemediator, RoleReporter, RoleHunter, RoleRouter:
		return Role(s), nil
	}
	return "", fmt.Errorf("%w: unknown AI agent role", shared.ErrValidation)
}

// Preset names the managed permission set an AI agent holds.
type Preset string

const (
	// PresetSuggest: reads, comments and opens approval requests. Every
	// change it would make is written as a comment for a person.
	PresetSuggest Preset = "suggest"
	// PresetTriage: also confirms, moves status, raises severity and assigns.
	// Changes that lower risk still always become approval requests.
	PresetTriage Preset = "triage"
)

// ParsePreset validates a preset an administrator may pick.
func ParsePreset(s string) (Preset, error) {
	switch Preset(s) {
	case PresetSuggest, PresetTriage:
		return Preset(s), nil
	}
	return "", fmt.Errorf("%w: unknown AI agent preset", shared.ErrValidation)
}

// presetPermissions are what each preset may do before the owners' ceiling
// and the deny list. They live in code, not in an editable role: nobody can
// widen an AI agent by editing a role, and an AI agent holds no database role
// at all (a trigger refuses one).
var presetPermissions = map[Preset][]string{
	PresetSuggest: {
		string(permission.FindingsRead), string(permission.FindingsComment), string(permission.FindingsWrite),
		string(permission.RemediationRead), string(permission.AssetsRead), string(permission.VulnerabilitiesRead),
		string(permission.ExposuresRead), string(permission.AITriageRead),
	},
}

func init() {
	presetPermissions[PresetTriage] = append(append([]string{}, presetPermissions[PresetSuggest]...),
		string(permission.FindingsStatus), string(permission.FindingsTriage), string(permission.FindingsSeverity),
		string(permission.FindingsAssign))
}

// Permissions lists the preset's permissions (a fresh copy; nil for an
// unknown preset).
func (p Preset) Permissions() []string {
	return append([]string(nil), presetPermissions[p]...)
}

// Status is whether an AI agent runs.
type Status string

const (
	StatusActive   Status = "active"
	StatusPaused   Status = "paused"
	StatusDisabled Status = "disabled"
)

// PauseReason says why an AI agent is paused or disabled.
type PauseReason string

const (
	PauseNoActiveOwner      PauseReason = "no_active_owner"
	PauseAttestationExpired PauseReason = "attestation_expired"
	PauseAdmin              PauseReason = "admin"
	PauseNoPermissions      PauseReason = "no_permissions"
)

// OwnerKind is a person or a team.
type OwnerKind string

const (
	OwnerUser OwnerKind = "user"
	OwnerTeam OwnerKind = "team"
)

// OwnerRef names one accountable owner (also the snapshot on a run and in
// provenance).
type OwnerRef struct {
	Kind OwnerKind `json:"kind"`
	ID   shared.ID `json:"id"`
	Name string    `json:"name"`
}

// AI agent is the AI profile of a service account.
type AIAgent struct {
	ID               shared.ID // the service account's user id
	TenantID         shared.ID
	Name             string
	Description      string
	Role             Role
	Preset           Preset
	Status           Status
	PauseReason      PauseReason
	DataClassCeiling DataClass
	Executor         Executor
	RunsPerHour      int
	ActionsPerHour   int
	TokensMonth      int
	AttestedAt       time.Time
	AttestedBy       *shared.ID
	AttestDueAt      time.Time
	Owners           []OwnerRef
	CreatedBy        *shared.ID
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// Defaults for a new AI agent.
const (
	DefaultRunsPerHour    = 60
	DefaultActionsPerHour = 200
)

// HealthReason is why an active AI agent must pause now ("" when it may run).
// activeOwners is the number of accountable owners that are active now.
func (a *AIAgent) HealthReason(now time.Time, activeOwners int) PauseReason {
	switch {
	case activeOwners == 0:
		return PauseNoActiveOwner
	case !now.Before(a.AttestDueAt):
		return PauseAttestationExpired
	}
	return ""
}

// AccountableText is the owners as one display line ("Team X, Ann").
func AccountableText(owners []OwnerRef) string {
	names := make([]string, 0, len(owners))
	for _, o := range owners {
		names = append(names, o.Name)
	}
	return strings.Join(names, ", ")
}

// The deny list: never effective for an AI agent, whatever its role says.
// Approving, resolving, deleting, exporting, revealing secrets, bulk changes
// and administering the organization stay with people.
var deniedExact = map[string]bool{
	string(permission.FindingsVerify):            true,
	string(permission.FindingsFixApply):          true,
	string(permission.FindingsBulkUpdate):        true,
	string(permission.CredentialsReveal):         true,
	string(permission.EvidenceReveal):            true,
	string(permission.FindingsLifecyclesWrite):   true,
	string(permission.FindingsRetestChecksWrite): true,
}

var deniedPrefixes = []string{
	"settings:", "team:", "integrations:", "audit:", "sensors:", "service_accounts:",
	"findings:suppressions:", "scans:", "ai_knowledge:",
	"ai_settings:", "ai_access:", "ai_connections:",
	// Every AI permission, later ones too; reading runs is the exception.
	"ai:",
}

var deniedSuffixes = []string{":approve", ":delete", ":export", ":reveal"}

// Denied reports a permission an AI agent never holds.
func Denied(p string) bool {
	p = aiperm.Canonical(p)
	if deniedExact[p] {
		return true
	}
	if p == "scans:read" || p == permission.AITriageRead.String() {
		return false
	}
	for _, pre := range deniedPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	for _, suf := range deniedSuffixes {
		if strings.HasSuffix(p, suf) {
			return true
		}
	}
	return false
}

// Effective is what an AI agent may do: its role's permissions, kept only
// where at least one accountable person holds them too (ceilingAll: one of
// them is an owner or administrator and holds everything), minus the deny
// list. Sorted.
func Effective(role []string, ceilingAll bool, ceiling []string) []string {
	role, ceiling = aiperm.CanonicalAll(role), aiperm.CanonicalAll(ceiling)
	held := make(map[string]bool, len(ceiling))
	for _, p := range ceiling {
		held[p] = true
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(role))
	for _, p := range role {
		if seen[p] || Denied(p) || (!ceilingAll && !held[p]) {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// AboveCeiling lists the role permissions no accountable person holds (the
// reason an assignment is refused). Denied permissions are not listed: they
// are dropped, not refused.
func AboveCeiling(role []string, ceilingAll bool, ceiling []string) []string {
	if ceilingAll {
		return nil
	}
	role, ceiling = aiperm.CanonicalAll(role), aiperm.CanonicalAll(ceiling)
	held := make(map[string]bool, len(ceiling))
	for _, p := range ceiling {
		held[p] = true
	}
	var out []string
	for _, p := range role {
		if !held[p] && !Denied(p) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}
