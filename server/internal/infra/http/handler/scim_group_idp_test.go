package handler

// SCIM Group requests as Okta and Entra ID send them: a rename keeps the
// members (and re-derives their role from the new name), the list pages
// with a cap, and the displayName / externalId lookup an IdP makes before
// creating a group returns only the match.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	scimapp "github.com/openctemio/openctem/server/internal/app/scim"
	"github.com/openctemio/openctem/server/pkg/domain/scimgroup"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type memGroupRepo struct {
	mu     sync.Mutex
	groups map[shared.ID]*scimgroup.ScimGroup
	order  []shared.ID
}

func newMemGroupRepo() *memGroupRepo {
	return &memGroupRepo{groups: map[shared.ID]*scimgroup.ScimGroup{}}
}

func (m *memGroupRepo) Create(_ context.Context, g *scimgroup.ScimGroup) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.groups[g.ID()] = scimgroup.Reconstruct(g.ID(), g.TenantID(), g.DisplayName(), g.ExternalID(), slices.Clone(g.Members()), g.CreatedAt(), g.UpdatedAt())
	m.order = append(m.order, g.ID())
	return nil
}

func (m *memGroupRepo) get(tenantID, id shared.ID) (*scimgroup.ScimGroup, error) {
	g, ok := m.groups[id]
	if !ok || g.TenantID() != tenantID {
		return nil, scimgroup.ErrNotFound
	}
	return g, nil
}

func (m *memGroupRepo) GetByID(_ context.Context, tenantID, id shared.ID) (*scimgroup.ScimGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, err := m.get(tenantID, id)
	if err != nil {
		return nil, err
	}
	return scimgroup.Reconstruct(g.ID(), g.TenantID(), g.DisplayName(), g.ExternalID(), slices.Clone(g.Members()), g.CreatedAt(), g.UpdatedAt()), nil
}

func (m *memGroupRepo) matching(tenantID shared.ID, f scimgroup.ListFilter) []*scimgroup.ScimGroup {
	var out []*scimgroup.ScimGroup
	for _, id := range m.order {
		g, ok := m.groups[id]
		if !ok || g.TenantID() != tenantID {
			continue
		}
		if f.DisplayName != "" && !strings.EqualFold(g.DisplayName(), f.DisplayName) {
			continue
		}
		if f.ExternalID != "" && g.ExternalID() != f.ExternalID {
			continue
		}
		out = append(out, g)
	}
	return out
}

func (m *memGroupRepo) ListByTenant(_ context.Context, tenantID shared.ID) ([]*scimgroup.ScimGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.matching(tenantID, scimgroup.ListFilter{}), nil
}

func (m *memGroupRepo) ListPage(_ context.Context, tenantID shared.ID, f scimgroup.ListFilter, offset, limit int) ([]*scimgroup.ScimGroup, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all := m.matching(tenantID, f)
	lo := min(offset, len(all))
	return all[lo:min(lo+limit, len(all))], len(all), nil
}

func (m *memGroupRepo) UpdateDisplayName(_ context.Context, tenantID, id shared.ID, n string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, err := m.get(tenantID, id)
	if err != nil {
		return err
	}
	g.SetDisplayName(n)
	return nil
}

func (m *memGroupRepo) Delete(_ context.Context, tenantID, id shared.ID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := m.get(tenantID, id); err != nil {
		return err
	}
	delete(m.groups, id)
	return nil
}

func (m *memGroupRepo) SetMembers(_ context.Context, tenantID, id shared.ID, users []shared.ID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, err := m.get(tenantID, id)
	if err != nil {
		return err
	}
	g.SetMembers(slices.Clone(users))
	return nil
}

func (m *memGroupRepo) AddMembers(_ context.Context, tenantID, id shared.ID, users []shared.ID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, err := m.get(tenantID, id)
	if err != nil {
		return nil //nolint:nilerr // another tenant's group: a no-op, as the repository
	}
	cur := g.Members()
	for _, u := range users {
		if !slices.Contains(cur, u) {
			cur = append(cur, u)
		}
	}
	g.SetMembers(cur)
	return nil
}

func (m *memGroupRepo) RemoveMembers(_ context.Context, tenantID, id shared.ID, users []shared.ID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, err := m.get(tenantID, id)
	if err != nil {
		return nil //nolint:nilerr // another tenant's group: a no-op, as the repository
	}
	g.SetMembers(slices.DeleteFunc(g.Members(), func(u shared.ID) bool { return slices.Contains(users, u) }))
	return nil
}

func (m *memGroupRepo) RoleGroupNamesForUser(_ context.Context, tenantID, userID shared.ID) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var names []string
	for _, g := range m.matching(tenantID, scimgroup.ListFilter{}) {
		if slices.Contains(g.Members(), userID) {
			names = append(names, g.DisplayName())
		}
	}
	sort.Strings(names)
	return names, nil
}

func (m *memGroupRepo) GetRoleMappings(context.Context, shared.ID) (map[string]scimgroup.RoleMapping, error) {
	return map[string]scimgroup.RoleMapping{}, nil
}

func (m *memGroupRepo) ReplaceRoleMappings(context.Context, shared.ID, scimgroup.RoleMappingPlan) error {
	return nil
}

// roleLog applies the roles the group service sets to the member store and
// records them.
type roleLog struct {
	mu      sync.Mutex
	roles   map[shared.ID]string // membership id -> role
	members *scimMemberStore
}

func (r *roleLog) UpdateMemberRole(_ context.Context, _, membershipID shared.ID, role string, _ *shared.ID, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roles[membershipID] = role
	if m := r.members.findMembership(membershipID); m != nil {
		return m.UpdateRole(tenantdom.Role(role))
	}
	return nil
}

type scimGroupEnv struct {
	*scimTestEnv
	repo  *memGroupRepo
	roles *roleLog
}

func newSCIMGroupEnv() *scimGroupEnv {
	e := newSCIMTestEnv()
	repo := newMemGroupRepo()
	roles := &roleLog{roles: map[shared.ID]string{}, members: e.members}
	e.handler.SetGroupService(scimapp.NewGroupService(repo, e.members, roles, logger.NewNop()))
	return &scimGroupEnv{scimTestEnv: e, repo: repo, roles: roles}
}

func (e *scimGroupEnv) createGroup(t *testing.T, name, externalID string, members ...shared.ID) string {
	t.Helper()
	refs := make([]map[string]string, 0, len(members))
	for _, m := range members {
		refs = append(refs, map[string]string{"value": m.String()})
	}
	body, _ := json.Marshal(map[string]any{
		"schemas": []string{scimGroupSchema}, "displayName": name, "externalId": externalID, "members": refs,
	})
	w := e.serve(t, e.handler.CreateGroup, http.MethodPost, "/scim/v2/Groups", body, "", false)
	if w.Code != http.StatusCreated {
		t.Fatalf("create group: %d %s", w.Code, w.Body.String())
	}
	var res scimGroupResource
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	return res.ID
}

func (e *scimGroupEnv) patch(t *testing.T, id, body string) *scimGroupResource {
	t.Helper()
	w := e.serve(t, e.handler.PatchGroup, http.MethodPatch, "/scim/v2/Groups/"+id, []byte(body), id, false)
	if w.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", w.Code, w.Body.String())
	}
	var res scimGroupResource
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	return &res
}

func (e *scimGroupEnv) roleOf(t *testing.T, userID shared.ID) string {
	t.Helper()
	return e.members.byUser[userID].Role().String()
}

// Okta renames a group with a replace that has no path and no members.
func TestSCIMGroup_OktaRenameKeepsMembers(t *testing.T) {
	e := newSCIMGroupEnv()
	a, b := e.seedMember(t, "a@example.com"), e.seedMember(t, "b@example.com")
	id := e.createGroup(t, "Engineering", "okta-1", a, b)

	res := e.patch(t, id, fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"replace","value":{"id":%q,"displayName":"viewer"}}]}`, id))
	if res.DisplayName != "viewer" {
		t.Fatalf("not renamed: %q", res.DisplayName)
	}
	if len(res.Members) != 2 {
		t.Fatalf("the rename dropped members: %d left", len(res.Members))
	}
	// The new name is a role group: the members' role is re-derived.
	if e.roleOf(t, a) != "viewer" || e.roleOf(t, b) != "viewer" {
		t.Fatalf("roles after the rename: %q %q, want viewer", e.roleOf(t, a), e.roleOf(t, b))
	}
}

// Entra ID renames with path displayName.
func TestSCIMGroup_EntraRenameByPath(t *testing.T) {
	e := newSCIMGroupEnv()
	a := e.seedMember(t, "a@example.com")
	id := e.createGroup(t, "Engineering", "", a)
	res := e.patch(t, id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"Replace","path":"displayName","value":"viewer"}]}`)
	if res.DisplayName != "viewer" || len(res.Members) != 1 {
		t.Fatalf("rename by path: name %q, %d members", res.DisplayName, len(res.Members))
	}
	if e.roleOf(t, a) != "viewer" {
		t.Fatalf("role after the rename to viewer: %q", e.roleOf(t, a))
	}
}

// A replace that names the members replaces them, also without a path; an
// unreadable member id refuses the request rather than emptying the group.
func TestSCIMGroup_MemberReplace(t *testing.T) {
	e := newSCIMGroupEnv()
	a, b := e.seedMember(t, "a@example.com"), e.seedMember(t, "b@example.com")
	id := e.createGroup(t, "Engineering", "", a)

	res := e.patch(t, id, fmt.Sprintf(`{"Operations":[{"op":"replace","value":{"displayName":"Eng","members":[{"value":%q}]}}]}`, b))
	if res.DisplayName != "Eng" || len(res.Members) != 1 || res.Members[0].Value != b.String() {
		t.Fatalf("replace without a path: %+v", res)
	}
	res = e.patch(t, id, `{"Operations":[{"op":"replace","path":"members","value":[]}]}`)
	if len(res.Members) != 0 {
		t.Fatalf("an explicit empty members replace kept %d", len(res.Members))
	}
	_ = e.patch(t, id, fmt.Sprintf(`{"Operations":[{"op":"add","path":"members","value":[{"value":%q}]}]}`, a))
	w := e.serve(t, e.handler.PatchGroup, http.MethodPatch, "/scim/v2/Groups/"+id,
		[]byte(`{"Operations":[{"op":"replace","path":"members","value":[{"value":"not-an-id"}]}]}`), id, false)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad member id: %d", w.Code)
	}
	if g, _ := e.repo.GetByID(context.Background(), e.tenantID, shared.MustIDFromString(id)); len(g.Members()) != 1 {
		t.Fatalf("a refused replace changed the members: %d", len(g.Members()))
	}
}

func listGroups(t *testing.T, e *scimGroupEnv, q url.Values) (int, struct {
	TotalResults int                 `json:"totalResults"`
	StartIndex   int                 `json:"startIndex"`
	ItemsPerPage int                 `json:"itemsPerPage"`
	Resources    []scimGroupResource `json:"Resources"`
},
) {
	t.Helper()
	w := e.serve(t, e.handler.ListGroups, http.MethodGet, "/scim/v2/Groups?"+q.Encode(), nil, "", false)
	var resp struct {
		TotalResults int                 `json:"totalResults"`
		StartIndex   int                 `json:"startIndex"`
		ItemsPerPage int                 `json:"itemsPerPage"`
		Resources    []scimGroupResource `json:"Resources"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	return w.Code, resp
}

// Okta and Entra look a group up by name before creating it.
func TestSCIMGroup_FilterLookups(t *testing.T) {
	e := newSCIMGroupEnv()
	e.createGroup(t, "Engineering", "ext-eng")
	e.createGroup(t, "Sales", "ext-sales")

	code, resp := listGroups(t, e, url.Values{"filter": {`displayName eq "engineering"`}})
	if code != http.StatusOK || resp.TotalResults != 1 || len(resp.Resources) != 1 || resp.Resources[0].DisplayName != "Engineering" {
		t.Fatalf("displayName lookup: %d %+v", code, resp)
	}
	_, resp = listGroups(t, e, url.Values{"filter": {`displayName eq "Marketing"`}, "excludedAttributes": {"members"}})
	if resp.TotalResults != 0 || len(resp.Resources) != 0 {
		t.Fatalf("no match must be an empty list: %+v", resp)
	}
	_, resp = listGroups(t, e, url.Values{"filter": {`externalId eq "ext-sales"`}})
	if resp.TotalResults != 1 || resp.Resources[0].DisplayName != "Sales" {
		t.Fatalf("externalId lookup: %+v", resp)
	}
	for _, f := range []string{`displayName co "Eng"`, `members eq "x"`, `displayName eq Engineering`, `displayName`} {
		if code, _ := listGroups(t, e, url.Values{"filter": {f}}); code != http.StatusBadRequest {
			t.Fatalf("filter %q: %d, want 400", f, code)
		}
	}
}

func TestSCIMGroup_ListPagesWithACap(t *testing.T) {
	e := newSCIMGroupEnv()
	for i := range 205 {
		e.createGroup(t, fmt.Sprintf("g-%03d", i), "")
	}
	_, resp := listGroups(t, e, url.Values{"startIndex": {"3"}, "count": {"2"}})
	if resp.TotalResults != 205 || resp.StartIndex != 3 || len(resp.Resources) != 2 || resp.Resources[0].DisplayName != "g-002" {
		t.Fatalf("page 3..4: %+v", resp)
	}
	for _, c := range []string{"500", "-1"} {
		_, resp = listGroups(t, e, url.Values{"count": {c}})
		if len(resp.Resources) > scimapp.MaxPageSize || resp.TotalResults != 205 {
			t.Fatalf("count=%s: %d resources, total %d", c, len(resp.Resources), resp.TotalResults)
		}
	}
	_, resp = listGroups(t, e, url.Values{"count": {"-1"}})
	if len(resp.Resources) != 0 {
		t.Fatalf("a negative count is 0: %d", len(resp.Resources))
	}
	_, resp = listGroups(t, e, url.Values{})
	if len(resp.Resources) != scimapp.DefaultPageSize {
		t.Fatalf("default page: %d", len(resp.Resources))
	}
}

func TestSCIM_ListUsers_PageCap(t *testing.T) {
	e := newSCIMTestEnv()
	for i := range 205 {
		e.seedMember(t, fmt.Sprintf("u%03d@example.com", i))
	}
	for c, want := range map[string]int{"500": scimapp.MaxPageSize, "1000000": scimapp.MaxPageSize, "-1": 0, "": scimapp.DefaultPageSize} {
		q := url.Values{}
		if c != "" {
			q.Set("count", c)
		}
		w := e.serve(t, e.handler.ListUsers, http.MethodGet, "/scim/v2/Users?"+q.Encode(), nil, "", false)
		var resp struct {
			TotalResults int              `json:"totalResults"`
			Resources    []map[string]any `json:"Resources"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		if len(resp.Resources) != want || resp.TotalResults != 205 {
			t.Fatalf("count=%q: %d resources (want %d), total %d", c, len(resp.Resources), want, resp.TotalResults)
		}
	}
}

// Another organization's SCIM token neither sees nor renames this
// organization's group.
func TestSCIMGroup_OtherTenantIsolated(t *testing.T) {
	e := newSCIMGroupEnv()
	a := e.seedMember(t, "a@example.com")
	id := e.createGroup(t, "Engineering", "", a)
	other := newSCIMTestEnv()
	other.handler.SetGroupService(scimapp.NewGroupService(e.repo, other.members, e.roles, logger.NewNop()))
	if _, resp := listGroups(t, &scimGroupEnv{scimTestEnv: other, repo: e.repo, roles: e.roles}, url.Values{}); resp.TotalResults != 0 {
		t.Fatalf("another tenant listed %d groups", resp.TotalResults)
	}
	w := other.serve(t, other.handler.PatchGroup, http.MethodPatch, "/scim/v2/Groups/"+id,
		[]byte(`{"Operations":[{"op":"replace","path":"displayName","value":"Owned"}]}`), id, false)
	if w.Code != http.StatusNotFound {
		t.Fatalf("another tenant renamed: %d", w.Code)
	}
	if g, _ := e.repo.GetByID(context.Background(), e.tenantID, shared.MustIDFromString(id)); g.DisplayName() != "Engineering" {
		t.Fatalf("name changed to %q", g.DisplayName())
	}
}
