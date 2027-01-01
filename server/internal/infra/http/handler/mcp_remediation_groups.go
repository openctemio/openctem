package handler

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

const mcpGroupSchema = `{"type":"object","properties":{` +
	`"without_task":{"type":"boolean","description":"count only findings that are in no task"},` +
	`"page":{"type":"integer","description":"page number, from 1"},` +
	`"limit":{"type":"integer","description":"rows per page (default 25, max 100)"}}}`

const (
	// maxShownOwners bounds the owners named for one group.
	maxShownOwners = 5
	// maxSplitIDs bounds the finding ids of one answer's suggested splits.
	maxSplitIDs = 500
)

type mcpGroup struct {
	remediationdom.GroupWork
	Owners []mcpGroupOwner `json:"owners,omitempty"`
	// Split is one task per owner, when the free findings have two or more.
	Split []mcpGroupPart `json:"suggested_split,omitempty"`
}

type mcpGroupOwner struct {
	UserID   string `json:"user_id,omitempty"`
	TeamID   string `json:"team_id,omitempty"`
	Name     string `json:"name"`
	Findings int    `json:"findings"`
}

// mcpGroupPart is named like the arguments of save_tasks.
type mcpGroupPart struct {
	Assignee   string   `json:"assignee,omitempty"`
	Team       string   `json:"team,omitempty"`
	Name       string   `json:"name"`
	Findings   int      `json:"findings"`
	FindingIDs []string `json:"finding_ids,omitempty"`
}

// toolListRemediationGroups lists remediation groups over the key owner's
// data scope (GroupService resolves it from the request). Gated by
// findings:read; the owners of the assets also need assets:read.
func (h *MCPHandler) toolListRemediationGroups(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a struct {
		WithoutTask bool `json:"without_task"`
		Page        int  `json:"page"`
		Limit       int  `json:"limit"`
	}
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, toolInputError{msgInvalidTenant}
	}
	groups, err := h.groups.ListGroupsWork(ctx, tid, a.WithoutTask)
	if err != nil {
		return nil, err
	}
	page, limit := pageOf(a.Page, a.Limit)
	lo := min((page-1)*limit, len(groups))
	hi := min(lo+limit, len(groups))
	shown, err := h.ownedGroups(ctx, tid, groups[lo:hi], a.WithoutTask)
	if err != nil {
		return nil, err
	}
	return untrustedResult(map[string]any{"groups": shown}, pageMeta(pagination.Pagination{Page: page, PerPage: limit}, int64(len(groups)))), nil
}

// ownedGroups adds the owners to groups and takes out what a secret is named
// by.
func (h *MCPHandler) ownedGroups(ctx context.Context, tenantID shared.ID, groups []remediationdom.GroupWork, freeOnly bool) ([]mcpGroup, error) {
	var owners map[string][]remediationdom.GroupOwner
	if middleware.HasPermission(ctx, string(permission.AssetsRead)) && len(groups) > 0 {
		keys := make([]string, len(groups))
		for i, g := range groups {
			keys[i] = g.Key
		}
		var err error
		if owners, err = h.groups.GroupOwners(ctx, tenantID, keys, freeOnly); err != nil {
			return nil, err
		}
	}
	ids := maxSplitIDs
	out := make([]mcpGroup, len(groups))
	for i, g := range groups {
		out[i] = mcpGroup{GroupWork: g}
		out[i].Owners, out[i].Split = ownersOf(owners[g.Key], &ids)
		out[i].Group = shownGroups([]remediationdom.Group{g.Group})[0]
	}
	return out, nil
}

// ownersOf shows the owners of one group and, when the findings nobody works
// on have two or more, one part for each; ids is how many finding ids the
// answer may still carry.
func ownersOf(list []remediationdom.GroupOwner, ids *int) (owners []mcpGroupOwner, split []mcpGroupPart) {
	for _, o := range list {
		var user, team string
		if o.UserID != nil {
			user = o.UserID.String()
		}
		if o.GroupID != nil {
			team = o.GroupID.String()
		}
		if len(owners) < maxShownOwners {
			owners = append(owners, mcpGroupOwner{UserID: user, TeamID: team, Name: shownOwner(o.Name, user == ""), Findings: o.Findings})
		}
		if len(o.Free) == 0 || len(split) == maxShownOwners {
			continue
		}
		part := mcpGroupPart{Assignee: user, Team: team, Name: shownOwner(o.Name, user == ""), Findings: len(o.Free)}
		for _, id := range o.Free[:min(len(o.Free), *ids)] {
			part.FindingIDs = append(part.FindingIDs, id.String())
		}
		*ids -= len(part.FindingIDs)
		split = append(split, part)
	}
	if len(split) < 2 {
		split = nil
	}
	return owners, split
}

// shownGroups are groups without the keyed hash of a secret, which its group is
// named by. The slice of the service stays as it is.
func shownGroups(groups []remediationdom.Group) []remediationdom.Group {
	const rotate = remediationdom.KindRotate + ":secret"
	out := slices.Clone(groups)
	for i, g := range out {
		if strings.HasPrefix(g.Key, rotate) {
			out[i].Key, out[i].Title = rotate, findingdetails.SecretTitle(g.Title)
		}
	}
	return out
}
