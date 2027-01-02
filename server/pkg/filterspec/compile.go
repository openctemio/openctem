package filterspec

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Actor is who a filter runs as. It cannot be built without a tenant, and
// the zero value is rejected by Compile.
type Actor struct {
	tenantID shared.ID
	userID   shared.ID
	isAdmin  bool
	scope    *shared.DataScope
	system   bool
	reason   string
	has      func(permission string) bool
}

// UserActorInput describes a request's caller.
type UserActorInput struct {
	TenantID shared.ID
	// UserID is the acting user; zero for a user-less API key.
	UserID shared.ID
	// IsAdmin is the request's owner/admin decision.
	IsAdmin bool
	// Scope is datascope.Enforcer.Resolve for this tenant: nil only for an
	// unrestricted caller (administrator, full-data role, internal call).
	Scope *shared.DataScope
	// Has reports the caller's permissions, for fields with a Permission;
	// nil denies every such field.
	Has func(permission string) bool
}

// UserActor is a request's caller.
func UserActor(in UserActorInput) (Actor, error) {
	if in.TenantID.IsZero() {
		return Actor{}, errors.New("filterspec: actor without a tenant")
	}
	if in.Scope != nil && in.Scope.TenantID != in.TenantID {
		return Actor{}, errors.New("filterspec: data scope belongs to another tenant")
	}
	if in.Scope != nil && in.Scope.UserID != in.UserID {
		return Actor{}, errors.New("filterspec: data scope belongs to another user")
	}
	return Actor{tenantID: in.TenantID, userID: in.UserID, isAdmin: in.IsAdmin, scope: in.Scope, has: in.Has}, nil
}

// SystemActor is background work whose output only administrators see. It
// keeps the tenant predicate and skips the data scope and the registry's
// member visibility rule. Call sites are allowlisted
// (systemactor_allowlist_test.go); reason is logged by callers.
func SystemActor(tenantID shared.ID, reason string) Actor {
	return Actor{tenantID: tenantID, system: true, reason: reason}
}

// TenantID returns the actor's tenant.
func (a Actor) TenantID() shared.ID { return a.tenantID }

// Restricted reports whether a data-scope predicate applies.
func (a Actor) Restricted() bool { return a.scope != nil && !a.system }

// AssetScopeSQL is the actor's data-scope predicate on assetExpr, with
// placeholders from $first, for a query over another table than the
// registry's (the software an asset runs, an alert's assets): the same
// predicate Compile adds. It is "TRUE" with no args when no scope applies
// (system work, or a caller the enforcer did not scope).
func (a Actor) AssetScopeSQL(assetExpr string, first int) (string, []any) {
	if a.system || a.scope == nil {
		return "TRUE", nil
	}
	return ScopeSQL(assetExpr, a.scope, first)
}

// member reports whether the registry's member visibility rule applies:
// every request caller that is not an administrator.
func (a Actor) member() bool { return !a.system && !a.isAdmin }

func (a Actor) may(permission string) bool {
	if permission == "" || a.system {
		return true
	}
	return a.has != nil && a.has(permission)
}

// Where is a compiled filter.
type Where struct {
	// SQL is a boolean expression starting with the tenant predicate.
	SQL string
	// Args are the bound values, numbered from the start argument.
	Args []any
	// OrderBy is "expr [DESC], ..., id" (without the ORDER BY keyword).
	OrderBy string
	// LeadsDefault: OrderBy starts as the registry's default order does (it is
	// that order, or one chosen with the same first key), so the index of the
	// default order gives its first rows without reading all of them.
	LeadsDefault bool
	// Unscoped is SQL without the caller's data scope, "" when they may see
	// every asset (but hidden ones).
	// It selects rows the caller may not see: use it only to narrow a query
	// that also applies SQL.
	Unscoped string
	// First is the first placeholder number; NextArg the next free one.
	First   int
	NextArg int
}

// Compile turns a spec into SQL for reg, as actor, with placeholders from $1.
func Compile(spec *Spec, reg *Registry, actor Actor) (*Where, error) {
	return CompileFrom(spec, reg, actor, 1)
}

// CompileFrom is Compile with placeholders starting at $first, for queries
// that bind other values before the filter.
func CompileFrom(spec *Spec, reg *Registry, actor Actor, first int) (*Where, error) {
	w, _, err := compileWith(spec, reg, actor, first)
	return w, err
}

// compileWith is CompileFrom returning its compiler, so CompileFacets can
// compile more predicates over the same placeholders.
func compileWith(spec *Spec, reg *Registry, actor Actor, first int) (*Where, *compiler, error) {
	if reg == nil || spec == nil {
		return nil, nil, errors.New("filterspec: nil registry or spec")
	}
	if actor.tenantID.IsZero() {
		return nil, nil, errors.New("filterspec: actor without a tenant")
	}
	if first < 1 {
		first = 1
	}
	c := &compiler{reg: reg, actor: actor, next: first}

	c.tenantPH = c.bind(actor.tenantID.String())
	parts := []string{reg.TenantSQL + " = " + c.tenantPH}
	scopeAt := 0 // where parts holds the scope of a restricted caller, 0: nowhere
	// An Unscoped registry (tenant configuration) has no asset to scope by;
	// its registry records why.
	if actor.Restricted() && reg.ScopeAssetSQL != "" {
		cond, args := AssigneeScopeSQL(reg.ScopeAssetSQL, reg.ScopeAssigneeSQL, actor.scope, c.next)
		if !actor.scope.Unrestricted {
			scopeAt = len(parts)
		}
		parts = append(parts, cond)
		c.args = append(c.args, args...)
		c.next += len(args)
	}
	if reg.MemberVisibility != "" && actor.member() {
		parts = append(parts, "("+c.render(reg.MemberVisibility, "")+")")
	}
	if spec.Root != nil {
		if s := c.node(spec.Root); s != "" {
			parts = append(parts, s)
		}
		if c.expensive > MaxExpensiveLeaves {
			c.e.param("filter", "too many pattern, contains or related-asset filters (max "+strconv.Itoa(MaxExpensiveLeaves)+"); narrow the filter", "", true)
		}
		if c.inetValues > MaxInetValues {
			c.e.param("filter", "too many IP addresses or ranges (max "+strconv.Itoa(MaxInetValues)+" in one filter); narrow the filter", "", true)
		}
	}
	if spec.Q != "" && reg.Search != nil {
		parts = append(parts, "("+c.search(spec.Q)+")")
	}
	order := c.orderBy(spec.Sort)
	if err := c.e.err(); err != nil {
		return nil, nil, err
	}
	w := &Where{SQL: strings.Join(parts, " AND "), Args: c.args, OrderBy: order, LeadsDefault: leadsDefault(spec.Sort, reg.DefaultSort), First: first, NextArg: c.next}
	if scopeAt > 0 {
		w.Unscoped = strings.Join(slices.Delete(parts, scopeAt, scopeAt+1), " AND ")
	}
	return w, c, nil
}

// leadsDefault reports whether sort is the default order or starts with its
// first key, in the same direction.
func leadsDefault(sort, def []SortKey) bool {
	return len(sort) == 0 || (len(def) > 0 && sort[0] == def[0])
}

// search renders the registry's search template for q.
func (c *compiler) search(q string) string {
	v := q
	if c.reg.Search.Pattern {
		v = "%" + EscapeLike(v) + "%"
	}
	tpl := c.bindUpper(c.reg.Search.Template, q)
	return c.render(tpl, c.bind(v))
}

// CompileFacets compiles base like Compile (the tenant predicate first, the
// caller's data scope, the member visibility rule, base's filter and q) and
// each facet's filter and q with the same compiler, so every facet predicate
// shares Where's placeholders and Args. A facet predicate is never a WHERE
// of its own: it is only for COUNT(*) FILTER (WHERE <predicate>) in a query
// whose WHERE is the returned, scoped Where.SQL. A facet with no filter is
// "TRUE". Fields are gated exactly as in Compile: a field the caller may
// not use is an error.
func CompileFacets(base *Spec, facets []*Spec, reg *Registry, actor Actor) (*Where, []string, error) {
	w, c, err := compileWith(base, reg, actor, 1)
	if err != nil {
		return nil, nil, err
	}
	preds := make([]string, len(facets))
	for i, f := range facets {
		if f == nil {
			return nil, nil, errors.New("filterspec: nil facet")
		}
		parts := []string{}
		if f.Root != nil {
			if s := c.node(f.Root); s != "" {
				parts = append(parts, s)
			}
		}
		if f.Q != "" && reg.Search != nil {
			parts = append(parts, "("+c.search(f.Q)+")")
		}
		preds[i] = "TRUE"
		if len(parts) > 0 {
			preds[i] = "(" + strings.Join(parts, " AND ") + ")"
		}
	}
	if err := c.e.err(); err != nil {
		return nil, nil, err
	}
	w.Args, w.NextArg = c.args, c.next
	return w, preds, nil
}

// ScopeSQL is the data-scope predicate "assetExpr is in the user's scope",
// with placeholders $first (user) and $first+1 (tenant). A restricted scope
// admits the user's scope rows; every scope leaves out the assets hidden
// from the user (NotHiddenSQL). postgres.dataScopeCondAt is this function.
func ScopeSQL(assetExpr string, scope *shared.DataScope, first int) (string, []any) {
	args := []any{scope.UserID.String(), scope.TenantID.String()}
	notHidden := NotHiddenSQL(assetExpr, first, first+1)
	if scope.Unrestricted {
		return notHidden, args
	}
	return fmt.Sprintf(
		"(%s IN (SELECT uaa.asset_id FROM user_accessible_assets uaa WHERE uaa.user_id = $%d AND uaa.tenant_id = $%d) AND %s)",
		assetExpr, first, first+1, notHidden), args
}

// ScopeProbeSQL is ScopeSQL for a condition checked on many rows that the
// planner may take for few, such as the package links of a component: each row
// looks up its own (user, tenant, asset) entry. ScopeSQL is joined, and a
// database without statistics, as right after a large import, can read all of
// the user's scope rows again for every row checked. IS TRUE keeps the lookup
// from being joined too. IN with IS TRUE is no way out: a list of scope rows
// too large for work_mem is then read again for every row.
//
// It takes the same arguments and admits exactly the same assets:
// TestScopeProbe_SameAssetsAsTheScopeRule_DB compares the two. Change both
// together.
func ScopeProbeSQL(assetExpr string, scope *shared.DataScope, first int) (string, []any) {
	if scope.Unrestricted {
		return ScopeSQL(assetExpr, scope, first)
	}
	return fmt.Sprintf(
		"((EXISTS (SELECT 1 FROM user_accessible_assets uaa WHERE uaa.user_id = $%d AND uaa.tenant_id = $%d AND uaa.asset_id = %s)) IS TRUE AND %s)",
		first, first+1, assetExpr, NotHiddenSQL(assetExpr, first, first+1)), []any{scope.UserID.String(), scope.TenantID.String()}
}

// AssigneeScopeSQL is ScopeSQL for a row a person can be assigned (a
// finding): a restricted caller also sees the rows assigned to them
// (assigneeExpr = the caller), and only those, still never on an asset hidden
// from them. Being the assignee grants view of the assigned row, not of its
// asset or the asset's other rows (docs/architecture/authorization-matrix.md,
// "Data scope"). An empty assigneeExpr is ScopeSQL.
//
// AssigneeScopeSetSQL is a second copy of this rule, allowed only because
// TestVulnerabilityCatalog_SameRowsAsTheVisibilityRule_DB compares the two:
// change both together until they are one function again.
func AssigneeScopeSQL(assetExpr, assigneeExpr string, scope *shared.DataScope, first int) (string, []any) {
	cond, args := ScopeSQL(assetExpr, scope, first)
	if scope.Unrestricted || assigneeExpr == "" {
		return cond, args
	}
	// The scope rows are read once into an array (an init plan) so the two
	// alternatives stay plain column conditions: the planner combines the
	// asset and assignee indexes (BitmapOr) instead of scanning every row of
	// the tenant, which "asset IN (subquery) OR assignee = $1" forces.
	return fmt.Sprintf(
		"((%s = ANY (ARRAY(SELECT uaa.asset_id FROM user_accessible_assets uaa WHERE uaa.user_id = $%d AND uaa.tenant_id = $%d)) OR %s = $%d) AND %s)",
		assetExpr, first, first+1, assigneeExpr, first, NotHiddenSQL(assetExpr, first, first+1)), args
}

// AssigneeScopeSetSQL is AssigneeScopeSQL for a read that goes through all of
// a tenant's findings once, to collect something from them: the same rows,
// with the scope rows hashed instead of read into an array. As a filter the
// array is searched from its start for every finding, which takes seconds for
// a person who sees thousands of assets. A read of few findings by an index
// uses AssigneeScopeSQL.
//
// A second copy of one rule, allowed only because
// TestVulnerabilityCatalog_SameRowsAsTheVisibilityRule_DB compares the two;
// they are to become one function again.
func AssigneeScopeSetSQL(assetExpr, assigneeExpr string, scope *shared.DataScope, first int) (string, []any) {
	cond, args := ScopeSQL(assetExpr, scope, first)
	if scope.Unrestricted || assigneeExpr == "" {
		return cond, args
	}
	return fmt.Sprintf(
		"((%s IN (SELECT uaa.asset_id FROM user_accessible_assets uaa WHERE uaa.user_id = $%d AND uaa.tenant_id = $%d) OR %s = $%d) AND %s)",
		assetExpr, first, first+1, assigneeExpr, first, NotHiddenSQL(assetExpr, first, first+1)), args
}

// HiddenAssetWhere is the condition "asset ph is hidden from user $userArg
// in tenant $tenantArg" (RFC-065 §15.3), for a query that binds ph
// ("FROM assets ph WHERE ..."): the asset is program-only, linked to a
// private program, and none of its programs is public or has the user in
// its active group. Owners never get a scope that applies it.
func HiddenAssetWhere(userArg, tenantArg int) string {
	return HiddenAssetWhereExpr(fmt.Sprintf("$%d", userArg), fmt.Sprintf("$%d", tenantArg))
}

// HiddenAssetWhereExpr is HiddenAssetWhere with SQL expressions for the
// user and the tenant (a placeholder, or a literal the caller built from a
// typed id).
func HiddenAssetWhereExpr(userExpr, tenantExpr string) string {
	return fmt.Sprintf(`ph.tenant_id = %[2]s AND ph.program_only
		AND EXISTS (SELECT 1 FROM asset_program_links pl
		            JOIN bounty_programs pp ON pp.tenant_id = pl.tenant_id AND pp.id = pl.program_id
		            WHERE pl.tenant_id = ph.tenant_id AND pl.asset_id = ph.id AND pp.visibility = 'private')
		AND NOT EXISTS (SELECT 1 FROM asset_program_links pl
		            JOIN bounty_programs pp ON pp.tenant_id = pl.tenant_id AND pp.id = pl.program_id
		            WHERE pl.tenant_id = ph.tenant_id AND pl.asset_id = ph.id
		              AND NOT %[3]s)`, userExpr, tenantExpr, ProgramHiddenSQL("pp", userExpr))
}

// ProgramHiddenSQL is the condition "program prog (a bounty_programs alias)
// is hidden from user userExpr": it is private and the user is not in its
// active group (RFC-065 §15.3). Owners never get a query that applies it.
// Everything a non-member may learn about programs through assets (which
// assets are hidden, which system tags an asset shows or matches) is
// derived from this one predicate.
func ProgramHiddenSQL(prog, userExpr string) string {
	return fmt.Sprintf(`(%[1]s.visibility = 'private' AND NOT EXISTS (
		SELECT 1 FROM groups pg JOIN group_members pgm ON pgm.group_id = pg.id
		WHERE pg.tenant_id = %[1]s.tenant_id AND pg.id = %[1]s.group_id AND pg.is_active
		  AND pgm.user_id = %[2]s))`, prog, userExpr)
}

// NotHiddenForViewer is NotHiddenSQL for a user given as a typed id (the
// id is rendered as a uuid literal, never as caller text).
func NotHiddenForViewer(assetExpr, tenantExpr string, userID shared.ID) string {
	return fmt.Sprintf("NOT EXISTS (SELECT 1 FROM assets ph WHERE ph.id = %s AND %s)", assetExpr,
		HiddenAssetWhereExpr("'"+userID.String()+"'::uuid", tenantExpr))
}

// NotHiddenSQL is the predicate "assetExpr is not hidden from user
// $userArg"; NULL-safe (a row with no asset is not hidden).
func NotHiddenSQL(assetExpr string, userArg, tenantArg int) string {
	return fmt.Sprintf("NOT EXISTS (SELECT 1 FROM assets ph WHERE ph.id = %s AND %s)", assetExpr, HiddenAssetWhere(userArg, tenantArg))
}

// EscapeLike escapes LIKE metacharacters for a pattern used with ESCAPE '\'.
func EscapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

type compiler struct {
	reg      *Registry
	actor    Actor
	args     []any
	next     int
	e        errs
	tenantPH string
	userPH   string
	// expensive counts the leaves of Field.Expensive fields and contains
	// leaves (MaxExpensiveLeaves).
	expensive int
	// inetValues counts the values of inet leaves (MaxInetValues).
	inetValues int
}

// render substitutes the template tokens: ArgToken with argPH, TenantToken
// with the tenant placeholder, UserToken with the acting user (bound once
// per compile; the zero UUID for a caller without a user, which matches no
// row, so a user-relative rule fails closed), and MemberToken with TRUE or
// FALSE (whether the member visibility rule applies to the actor).
func (c *compiler) render(tpl, argPH string) string {
	if strings.Contains(tpl, UserToken) && c.userPH == "" {
		c.userPH = c.bind(c.actor.userID.String()) + "::uuid"
	}
	member := "FALSE"
	if c.actor.member() {
		member = "TRUE"
	}
	return strings.NewReplacer(ArgToken, argPH, TenantToken, c.tenantPH, UserToken, c.userPH, MemberToken, member).Replace(tpl)
}

// renderExpr renders the tokens of a field's SQL or SortSQL; an expression
// without a token is returned as is.
func (c *compiler) renderExpr(expr string) string {
	if !strings.Contains(expr, "{") {
		return expr
	}
	return c.render(expr, "")
}

func (c *compiler) bind(v any) string {
	c.args = append(c.args, v)
	p := "$" + strconv.Itoa(c.next)
	c.next++
	return p
}

func (c *compiler) node(n *Node) string {
	switch {
	case n.Leaf != nil:
		return c.leaf(n.Leaf)
	case n.Not != nil:
		inner := c.node(n.Not)
		if inner == "" {
			return ""
		}
		// NOT over a three-valued predicate: a NULL comparison must count as
		// "not matched", so NOT(NULL) is treated as true.
		return "(NOT COALESCE(" + inner + ", FALSE))"
	case n.Any != nil:
		return c.group(n.Any, " OR ", "FALSE")
	default:
		return c.group(n.All, " AND ", "TRUE")
	}
}

func (c *compiler) group(kids []*Node, sep, empty string) string {
	parts := make([]string, 0, len(kids))
	for _, k := range kids {
		if s := c.node(k); s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		return empty
	}
	return "(" + strings.Join(parts, sep) + ")"
}

func (c *compiler) leaf(l *Leaf) string {
	f, ok := c.reg.fields[l.Field]
	if !ok || !c.actor.may(f.Permission) || !f.allows(l.Op) {
		// Same answer for a missing field and a forbidden one: no oracle.
		c.fail(l, "unknown field")
		return ""
	}
	if f.BoolTemplate != "" && l.Op == OpEq {
		if l.Values[0] == true {
			return "(" + c.render(f.BoolTemplate, "") + ")"
		}
		return "(NOT COALESCE((" + c.render(f.BoolTemplate, "") + "), FALSE))"
	}
	if f.EnumTemplates != nil && l.Op == OpEq {
		v, _ := l.Values[0].(string)
		tpl, ok := f.EnumTemplates[v]
		if !ok {
			// The parser checks the enum; this is defense in depth.
			c.fail(l, "unknown value")
			return ""
		}
		if strings.Contains(tpl, UserToken) && !f.UserOptional && (c.actor.system || c.actor.userID.IsZero()) {
			// "related to me" has no meaning without a user.
			c.fail(l, "unknown field")
			return ""
		}
		return "(" + c.render(tpl, "") + ")"
	}
	if f.Expensive || l.Op == OpContains {
		c.expensive++
	}
	if len(f.EnumExpand) > 0 {
		l = expandEnumLeaf(f, l)
	}
	if f.Expand != nil {
		l = expandValueLeaf(f, l)
	}
	if tpl, ok := f.Templates[l.Op]; ok {
		if strings.Contains(tpl, UserToken) && !f.UserOptional && (c.actor.system || c.actor.userID.IsZero()) {
			// "related to me" has no meaning without a user.
			c.fail(l, "unknown field")
			return ""
		}
		return c.template(f, l, tpl)
	}
	col := c.renderExpr(f.SQL)
	switch l.Op {
	case OpEq:
		return "(" + col + " = " + c.bindValue(f, l.Values[0]) + ")"
	case OpNe:
		s := col + " <> " + c.bindValue(f, l.Values[0])
		if f.Nullable {
			return "(" + s + " OR " + col + " IS NULL)"
		}
		return "(" + s + ")"
	case OpIn:
		if len(l.Values) == 1 {
			return "(" + col + " = " + c.bindValue(f, l.Values[0]) + ")"
		}
		return "(" + col + " = ANY(" + c.bindArray(f, l.Values) + "))"
	case OpNotIn:
		s := col + " <> ALL(" + c.bindArray(f, l.Values) + ")"
		if f.Nullable {
			return "(" + s + " OR " + col + " IS NULL)"
		}
		return "(" + s + ")"
	case OpGte:
		return "(" + col + " >= " + c.bindValue(f, l.Values[0]) + ")"
	case OpGt:
		return "(" + col + " > " + c.bindValue(f, l.Values[0]) + ")"
	case OpLte:
		return "(" + col + " <= " + c.bindValue(f, l.Values[0]) + ")"
	case OpLt:
		return "(" + col + " < " + c.bindValue(f, l.Values[0]) + ")"
	case OpIsNull:
		if l.Values[0] == true {
			return "(" + col + " IS NULL)"
		}
		return "(" + col + " IS NOT NULL)"
	case OpContains:
		s, _ := l.Values[0].(string)
		return "(" + col + " ILIKE " + c.bind("%"+EscapeLike(s)+"%") + ` ESCAPE '\')`
	}
	c.fail(l, "unsupported operator")
	return ""
}

// expandEnumLeaf returns l with every value followed by the values it also
// matches (Field.EnumExpand); eq and ne become in and not_in when a value
// expands. l itself is not changed.
func expandEnumLeaf(f *Field, l *Leaf) *Leaf {
	switch l.Op {
	case OpEq, OpNe, OpIn, OpNotIn:
	default:
		return l
	}
	vals := make([]any, 0, len(l.Values)+1)
	seen := make(map[string]bool, len(l.Values)+1)
	for _, v := range l.Values {
		s, ok := v.(string)
		if !ok {
			return l
		}
		for _, x := range append([]string{s}, f.EnumExpand[s]...) {
			if !seen[x] {
				seen[x] = true
				vals = append(vals, x)
			}
		}
	}
	if len(vals) == len(l.Values) {
		return l
	}
	out := *l
	out.Values = vals
	switch l.Op {
	case OpEq:
		out.Op = OpIn
	case OpNe:
		out.Op = OpNotIn
	}
	return &out
}

// expandValueLeaf returns l with every string value replaced by the values
// Field.Expand binds for it; eq becomes in and ne becomes not_in. l itself is
// not changed.
func expandValueLeaf(f *Field, l *Leaf) *Leaf {
	switch l.Op {
	case OpEq, OpNe, OpIn, OpNotIn:
	default:
		return l
	}
	vals := make([]any, 0, 2*len(l.Values))
	seen := make(map[string]bool, 2*len(l.Values))
	for _, v := range l.Values {
		s, _ := v.(string)
		for _, x := range f.Expand(s) {
			if !seen[x] {
				seen[x] = true
				vals = append(vals, x)
			}
		}
	}
	out := *l
	out.Values = vals
	switch l.Op {
	case OpEq:
		out.Op = OpIn
	case OpNe:
		out.Op = OpNotIn
	}
	return &out
}

// template renders a registry template. Multi-value operators bind one
// array; others bind the single value. is_null templates bind nothing.
func (c *compiler) template(f *Field, l *Leaf, tpl string) string {
	if l.Op == OpIsNull {
		if l.Values[0] == true {
			return "(" + c.render(tpl, "") + ")"
		}
		return "(NOT (" + c.render(tpl, "") + "))"
	}
	if !strings.Contains(tpl, ArgToken) {
		// A constant-value field ("related_to=me"): nothing to bind.
		return "(" + c.render(tpl, "") + ")"
	}
	if f.Type == TypeInet {
		c.inetValues += len(l.Values)
		// One index range scan per value (an array would hide the range
		// from the planner): an OR of the template, each value bound once.
		parts := make([]string, 0, len(l.Values))
		for _, v := range l.Values {
			parts = append(parts, "("+c.render(tpl, c.bindValue(f, v))+")")
		}
		return "(" + strings.Join(parts, " OR ") + ")"
	}
	var ph string
	switch l.Op {
	case OpIn, OpNotIn:
		ph = c.bindArray(f, l.Values)
	case OpContains:
		s, _ := l.Values[0].(string)
		// A search template reused as a contains field (the query
		// language's text term) also takes the exact value.
		tpl = c.bindUpper(tpl, s)
		ph = c.bind("%" + EscapeLike(s) + "%")
	default:
		ph = c.bindValue(f, l.Values[0])
	}
	return "(" + c.render(tpl, ph) + ")"
}

// bindUpper replaces UpperToken in tpl with one placeholder bound to text
// trimmed and upper-cased (an exact identifier match, never a pattern).
func (c *compiler) bindUpper(tpl, text string) string {
	if !strings.Contains(tpl, UpperToken) {
		return tpl
	}
	return strings.ReplaceAll(tpl, UpperToken, c.bind(strings.ToUpper(strings.TrimSpace(text))))
}

func (c *compiler) bindValue(f *Field, v any) string {
	if d, ok := v.(Day); ok {
		zone := c.render(f.ZoneSQL, "")
		if d.End {
			return "(((" + c.bind(d.Date) + "::date + 1)::timestamp AT TIME ZONE " + zone + ") - INTERVAL '1 microsecond')"
		}
		return "((" + c.bind(d.Date) + "::date)::timestamp AT TIME ZONE " + zone + ")"
	}
	p := c.bind(v)
	switch f.Type {
	case TypeID:
		return p + "::uuid"
	case TypeTime:
		return p + "::timestamptz"
	case TypeInt:
		return p + "::bigint"
	case TypeNumber:
		// No cast: the parameter takes the column's type (numeric columns
		// keep their index; a float8 cast would cast the column instead).
		return p
	case TypeBool:
		return p + "::boolean"
	case TypeInet:
		return p + "::inet"
	}
	return p
}

func (c *compiler) bindArray(f *Field, vals []any) string {
	switch f.Type {
	case TypeInt:
		a := make([]int64, len(vals))
		for i, v := range vals {
			a[i], _ = v.(int64)
		}
		return c.bind(pq.Array(a)) + "::bigint[]"
	case TypeNumber:
		a := make([]float64, len(vals))
		for i, v := range vals {
			a[i], _ = v.(float64)
		}
		return c.bind(pq.Array(a)) // typed by the column, as above
	case TypeBool:
		a := make([]bool, len(vals))
		for i, v := range vals {
			a[i], _ = v.(bool)
		}
		return c.bind(pq.Array(a)) + "::boolean[]"
	case TypeTime:
		a := make([]string, len(vals))
		for i, v := range vals {
			t, _ := v.(time.Time)
			a[i] = t.Format(time.RFC3339Nano)
		}
		return c.bind(pq.Array(a)) + "::timestamptz[]"
	}
	a := make([]string, len(vals))
	for i, v := range vals {
		a[i], _ = v.(string)
	}
	if f.Type == TypeID {
		return c.bind(pq.Array(a)) + "::uuid[]"
	}
	return c.bind(pq.Array(a)) + "::text[]"
}

func (c *compiler) orderBy(keys []SortKey) string {
	if len(keys) == 0 {
		keys = c.reg.DefaultSort
	}
	parts := make([]string, 0, len(keys)+1)
	for _, k := range keys {
		f, ok := c.reg.fields[k.Field]
		if !ok || !f.Sortable || !c.actor.may(f.Permission) {
			c.e.param("sort", c.reg.notSortable(c.actor.may), safeName(k.Field), false)
			continue
		}
		expr := f.SortSQL
		if expr == "" {
			expr = f.SQL
		}
		expr = c.renderExpr(expr)
		// Postgres defaults (ASC NULLS LAST, DESC NULLS FIRST) so the order
		// matches the sort indexes of non-null columns; a nullable field
		// sorted descending keeps its unset rows last ("highest CVSS first"
		// must not start with the unscored).
		switch {
		case k.Desc && f.Nullable:
			expr += " DESC NULLS LAST"
		case k.Desc:
			expr += " DESC"
		default:
			expr += " ASC"
		}
		parts = append(parts, expr)
	}
	parts = append(parts, c.reg.IDSQL)
	return strings.Join(parts, ", ")
}

func (c *compiler) fail(l *Leaf, reason string) {
	if l.srcPath {
		c.e.path(l.src, reason, "", true)
		return
	}
	src := l.src
	if src == "" {
		src = l.Field
	}
	c.e.param(src, reason, "", true)
}
