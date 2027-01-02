package accessreview

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// AI levels as shown on a row.
const (
	AINone = "none"
	AIUse  = "use"
	AIWork = "work"
)

// RoleRef is a role a subject holds. A role reached through a team names the
// team.
type RoleRef struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	TeamID     string `json:"team_id,omitempty"`
	Custom     bool   `json:"custom,omitempty"`
	Privileged bool   `json:"privileged,omitempty"`
	// Administrator is the built-in owner or administrator role.
	Administrator bool `json:"administrator,omitempty"`
}

// TeamRef is a team the subject is in.
type TeamRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Snapshot is a subject's access at one moment.
type Snapshot struct {
	Kind        Kind       `json:"kind"`
	Role        string     `json:"role,omitempty"` // membership role
	Status      string     `json:"status,omitempty"`
	Outside     bool       `json:"outside,omitempty"`
	Roles       []RoleRef  `json:"roles,omitempty"`
	Teams       []TeamRef  `json:"teams,omitempty"`
	Permissions []string   `json:"permissions,omitempty"`
	FullData    bool       `json:"full_data,omitempty"`
	AI          string     `json:"ai,omitempty"`
	Grants      int        `json:"direct_grants,omitempty"`
	LastGrant   *time.Time `json:"last_grant,omitempty"`

	// Not part of the access: they do not change the version.
	LastSeen *time.Time `json:"last_seen,omitempty"`
	Since    time.Time  `json:"since"`
	Apps     int        `json:"apps,omitempty"`
	Keys     int        `json:"keys,omitempty"`
}

func (s Snapshot) roleKeys() []string {
	out := make([]string, 0, len(s.Roles))
	for _, r := range s.Roles {
		out = append(out, r.ID+"/"+r.TeamID)
	}
	slices.Sort(out)
	return out
}

func (s Snapshot) teamIDs() []string {
	out := make([]string, 0, len(s.Teams))
	for _, t := range s.Teams {
		out = append(out, t.ID)
	}
	slices.Sort(out)
	return out
}

// Version identifies the access itself. A reviewer's "keep" carries it back;
// when it no longer matches, what they saw is not what the subject has.
func (s Snapshot) Version() string {
	perms := slices.Clone(s.Permissions)
	slices.Sort(perms)
	var lastGrant int64
	if s.LastGrant != nil {
		lastGrant = s.LastGrant.UnixMicro()
	}
	b, _ := json.Marshal([]any{
		s.Kind, s.Role, s.Status, s.Outside, s.roleKeys(), s.teamIDs(), perms,
		s.FullData, s.AI, s.Grants, lastGrant,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// RoleNames is what the subject can do, in role names.
func (s Snapshot) RoleNames() []string {
	out := make([]string, 0, len(s.Roles))
	for _, r := range s.Roles {
		if !slices.Contains(out, r.Name) {
			out = append(out, r.Name)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return out
}

// TeamNames lists the subject's teams.
func (s Snapshot) TeamNames() []string {
	out := make([]string, 0, len(s.Teams))
	for _, t := range s.Teams {
		out = append(out, t.Name)
	}
	slices.Sort(out)
	return out
}
