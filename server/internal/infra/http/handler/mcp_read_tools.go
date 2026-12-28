package handler

// Reading what the person has set up: their saved views
// (docs/specs/agent-read.md).

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	savedviewapp "github.com/openctemio/openctem/server/internal/app/savedview"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/savedview"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// mcpSavedViews reads the saved views a person may use (*savedviewapp.Service).
type mcpSavedViews interface {
	List(ctx context.Context, c savedviewapp.Caller, page string) ([]*savedview.View, error)
	Spec(ctx context.Context, c savedviewapp.Caller, id shared.ID, page string) (*filterspec.Spec, *savedview.View, error)
}

const (
	maxSavedViews = 100

	viewOfOrganization = summaryScopeOrganization
	viewOfGroup        = "group"

	// metaMore says beside a list that there is more than it holds.
	metaMore = "more"
	// metaTotal is how many there are.
	metaTotal = "total"
)

// SetSavedViews enables list_saved_views and the view of list_findings.
func (h *MCPHandler) SetSavedViews(s mcpSavedViews) {
	h.views = s
	h.tools = append(h.tools, mcpTool{
		Name: "list_saved_views",
		Description: "The saved views of the Findings page the user has: their own and those shared with their groups or the " +
			"organization. Give the id or the exact name as view to list_findings." + mcpUntrustedHint,
		InputSchema:  json.RawMessage(`{"type":"object","properties":{}}`),
		RequiredPerm: string(permission.FindingsRead),
		Class:        aipolicy.ClassInternal,
		Found:        true,
		Find:         []string{"saved views", "my filters", "saved filter", "chế độ xem đã lưu", "bộ lọc đã lưu"},
		call:         h.toolListSavedViews,
	})
}

type savedViewDTO struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Mine: the person made it. SharedWith is group or organization.
	Mine       bool   `json:"mine"`
	SharedWith string `json:"shared_with,omitempty"`
}

func (h *MCPHandler) toolListSavedViews(ctx context.Context, tenantID string, _ json.RawMessage) (any, error) {
	c, err := h.viewCaller(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	list, err := h.views.List(ctx, c, savedview.PageFindings)
	if err != nil {
		return nil, err
	}
	rows := make([]savedViewDTO, 0, min(len(list), maxSavedViews))
	for _, v := range list[:min(len(list), maxSavedViews)] {
		row := savedViewDTO{ID: v.ID.String(), Name: v.Name, Description: v.Description, Mine: v.OwnerID == c.UserID}
		switch {
		case v.SharedWithOrg:
			row.SharedWith = viewOfOrganization
		case v.GroupID != nil:
			row.SharedWith = viewOfGroup
		}
		rows = append(rows, row)
	}
	return untrustedResult(map[string]any{"views": rows}, map[string]any{metaTotal: len(list), metaMore: len(list) > len(rows)}), nil
}

func (h *MCPHandler) viewCaller(ctx context.Context, tenantID string) (savedviewapp.Caller, error) {
	none := savedviewapp.Caller{}
	if h.views == nil {
		return none, toolInputError{"saved views are not available here"}
	}
	user, err := requireActingUser(ctx)
	if err != nil {
		return none, err
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return none, toolInputError{msgInvalidTenant}
	}
	uid, err := shared.IDFromString(user)
	if err != nil {
		return none, errMCPNotFound
	}
	return savedviewapp.Caller{TenantID: tid, UserID: uid, Has: func(p string) bool { return middleware.HasPermission(ctx, p) }}, nil
}

var errNoSuchView = toolInputError{"no saved view of the Findings page has this id or name for this user; see list_saved_views"}

// withSavedView lays the request over the saved view, as GET /findings?view=
// does: the stored filter runs as the caller, and what the request names
// replaces it field by field. A view the person may not use and one that does
// not exist get the same answer.
func (h *MCPHandler) withSavedView(ctx context.Context, tenantID string, spec *filterspec.Spec, view string) (*filterspec.Spec, error) {
	view = strings.TrimSpace(view)
	if view == "" {
		return spec, nil
	}
	c, err := h.viewCaller(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	id, err := shared.IDFromString(view)
	if err != nil {
		if id, err = h.viewNamed(ctx, c, view); err != nil {
			return nil, err
		}
	}
	stored, _, err := h.views.Spec(ctx, c, id, savedview.PageFindings)
	switch {
	case errors.Is(err, savedview.ErrNotFound): //errmap:ok the answer names no view, and says where to look
		return nil, errNoSuchView
	case err != nil:
		return nil, filterInputError(err)
	}
	if err := h.filtersByWhatIsSent(ctx, stored, true); err != nil {
		return nil, err
	}
	out, err := filterspec.Overlay(stored, spec)
	if err != nil {
		return nil, filterInputError(err)
	}
	return out, nil
}

func (h *MCPHandler) viewNamed(ctx context.Context, c savedviewapp.Caller, name string) (shared.ID, error) {
	list, err := h.views.List(ctx, c, savedview.PageFindings)
	if err != nil {
		return shared.ID{}, err
	}
	var found []shared.ID
	for _, v := range list {
		if strings.EqualFold(strings.TrimSpace(v.Name), name) {
			found = append(found, v.ID)
		}
	}
	switch len(found) {
	case 0:
		return shared.ID{}, errNoSuchView
	case 1:
		return found[0], nil
	}
	return shared.ID{}, toolInputError{"several saved views have this name; give the id from list_saved_views"}
}

// tooManyConditions: a view and a filter together can hold more than a list runs.
func tooManyConditions(spec *filterspec.Spec) error {
	if len(spec.Leaves()) > filterspec.MaxLeaves {
		return toolInputError{"the view and the other filters together have too many conditions"}
	}
	return nil
}
