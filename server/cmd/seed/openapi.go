package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// The OpenAPI step calls every tenant write operation of the running API's
// own contract (GET /openapi.yaml) with bodies built from the request schema:
// first with the required fields only, then with every field filled with
// edge-case values. Path parameters come from objects created earlier or
// listed from the API. Operations that could lock the seed out or destroy
// data are not called (opDenied). Every answer is recorded in api-ops.jsonl;
// unexpected non-2xx answers also go to errors.jsonl.

// JSchema is the subset of a Swagger 2.0 schema the generator reads.
type JSchema struct {
	Ref         string              `json:"$ref,omitempty"`
	Type        string              `json:"type,omitempty"`
	Format      string              `json:"format,omitempty"`
	Properties  map[string]*JSchema `json:"properties,omitempty"`
	Required    []string            `json:"required,omitempty"`
	Items       *JSchema            `json:"items,omitempty"`
	Enum        []any               `json:"enum,omitempty"`
	MaxLength   *int                `json:"maxLength,omitempty"`
	MinLength   *int                `json:"minLength,omitempty"`
	Minimum     *float64            `json:"minimum,omitempty"`
	Maximum     *float64            `json:"maximum,omitempty"`
	MaxItems    *int                `json:"maxItems,omitempty"`
	MinItems    *int                `json:"minItems,omitempty"`
	AllOf       []*JSchema          `json:"allOf,omitempty"`
	Description string              `json:"description,omitempty"`
}

// OpParam is one operation parameter.
type OpParam struct {
	In       string   `json:"in"`
	Name     string   `json:"name"`
	Required bool     `json:"required"`
	Type     string   `json:"type"`
	Enum     []any    `json:"enum"`
	Schema   *JSchema `json:"schema"`
}

// Operation is one API operation.
type Operation struct {
	Method     string
	Path       string
	Summary    string    `json:"summary"`
	Parameters []OpParam `json:"parameters"`
}

// Spec is the parsed contract.
type Spec struct {
	Paths       map[string]map[string]json.RawMessage `json:"paths"`
	Definitions map[string]*JSchema                   `json:"definitions"`
}

// ParseSpec reads the served spec. The served document can carry a stray
// "host: ..." line inside a description (the server rewrites every line that
// starts with "host: "), which breaks YAML; such indented lines are dropped.
func ParseSpec(raw []byte) (*Spec, error) {
	lines := strings.Split(string(raw), "\n")
	out := lines[:0]
	for i, l := range lines {
		if i > 0 && strings.HasPrefix(l, "host: ") && strings.HasPrefix(lines[i-1], " ") {
			continue
		}
		out = append(out, l)
	}
	var doc any
	if err := yaml.Unmarshal([]byte(strings.Join(out, "\n")), &doc); err != nil {
		return nil, err
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	s := &Spec{}
	return s, json.Unmarshal(b, s)
}

// Operations returns the operations sorted for seeding.
func (s *Spec) Operations() []*Operation {
	var ops []*Operation
	for p, methods := range s.Paths {
		for m, raw := range methods {
			mu := strings.ToUpper(m)
			if mu != http.MethodPost && mu != http.MethodPut && mu != http.MethodPatch {
				continue
			}
			op := &Operation{Method: mu, Path: p}
			if err := json.Unmarshal(raw, op); err != nil {
				continue
			}
			ops = append(ops, op)
		}
	}
	sort.Slice(ops, func(i, j int) bool {
		ri, rj := opRank(ops[i]), opRank(ops[j])
		if ri != rj {
			return ri < rj
		}
		return ops[i].Path+ops[i].Method < ops[j].Path+ops[j].Method
	})
	return ops
}

func opRank(o *Operation) int {
	params := strings.Count(o.Path, "{") - strings.Count(o.Path, "{tenant}")
	r := params * 10
	if o.Method != http.MethodPost {
		r += 5
	}
	return r
}

var reOpDenied = regexp.MustCompile(`(?i)(delete|remove|purge|erase|wipe|offboard|suspend|deactivate|disable|/leave|transfer|ownership|revoke|logout|sessions|password|mfa|2fa|totp|webauthn|passkey|recovery|/sso|saml|oidc|scim|allowlist|ip-|identity-provider|/idp|login-policy|security-polic|step-up|rotate|/reset|deletion|/account|danger|retention|emergency|break-glass|impersonat|/me/|/auth/|^/admin|client-errors|bulk-delete|/kill|/cancel-all|signup|/users/me)`)

// opDenied reports operations the seed never calls.
func opDenied(o *Operation) bool { return reOpDenied.MatchString(o.Path) }

// IDRegistry remembers object ids per collection path ("assets", "pentest/campaigns").
type IDRegistry struct {
	ids map[string][]string
}

func (r *IDRegistry) add(coll, id string) {
	if id == "" {
		return
	}
	for _, x := range r.ids[coll] {
		if x == id {
			return
		}
	}
	r.ids[coll] = append(r.ids[coll], id)
}

// collectionOf returns the collection a path parameter belongs to: the literal
// segments before it, without the tenant prefix.
func collectionOf(path, param string) string {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	lit := []string{}
	for _, s := range segs {
		if s == "{"+param+"}" {
			break
		}
		if strings.HasPrefix(s, "{") {
			lit = []string{} // a deeper collection starts after another id
			continue
		}
		lit = append(lit, s)
	}
	return strings.Join(lit, "/")
}

// lookup finds ids for a collection, or for a field name such as asset_id.
func (r *IDRegistry) lookup(key string) []string {
	if v := r.ids[key]; len(v) > 0 {
		return v
	}
	base := strings.TrimSuffix(strings.TrimSuffix(key, "_ids"), "_id")
	base = strings.ReplaceAll(base, "_", "-")
	cands := []string{base + "s", strings.TrimSuffix(base, "y") + "ies", base, base + "es"}
	keys := make([]string, 0, len(r.ids))
	for k := range r.ids {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, c := range cands {
		for _, k := range keys {
			if (k == c || strings.HasSuffix(k, "/"+c)) && len(r.ids[k]) > 0 {
				return r.ids[k]
			}
		}
	}
	return nil
}

// OpenAPIRunner calls the contract's write operations.
type OpenAPIRunner struct {
	S        *Seeder
	C        *Client
	Spec     *Spec
	Reg      *IDRegistry
	ColEnums map[string][]string // column name -> CHECK enumeration (any table)
	Slug     string
	out      *os.File
	Stats    map[string]int
}

func (r *OpenAPIRunner) resolve(s *JSchema) *JSchema {
	for depth := 0; s != nil && depth < 10; depth++ {
		if s.Ref != "" {
			s = r.Spec.Definitions[strings.TrimPrefix(s.Ref, "#/definitions/")]
			continue
		}
		if len(s.AllOf) > 0 && s.Properties == nil {
			s = s.AllOf[0]
			continue
		}
		return s
	}
	return s
}

// body builds a request body for schema s. full fills every property with
// edge values; otherwise only required properties with plain values.
func (r *OpenAPIRunner) body(s *JSchema, field string, full bool, row, depth int) any {
	s = r.resolve(s)
	if s == nil || depth > 6 {
		return nil
	}
	if len(s.Enum) > 0 {
		return s.Enum[row%len(s.Enum)]
	}
	switch s.Type {
	case "object", "":
		return r.object(s, full, row, depth)
	case "array":
		return r.array(s, field, full, row, depth)
	case "boolean":
		return row%2 == 0
	case kInteger, kNumber:
		return numberFor(s, field, row)
	case "string":
		return r.str(s, field, full, row)
	}
	return nil
}

func (r *OpenAPIRunner) object(s *JSchema, full bool, row, depth int) any {
	if len(s.Properties) == 0 {
		switch {
		case s.Type != "object":
			return nil
		case full:
			return M{seedWord: true, modNote: EdgeText(row, 120)}
		default:
			return M{}
		}
	}
	req := map[string]bool{}
	for _, n := range s.Required {
		req[n] = true
	}
	names := make([]string, 0, len(s.Properties))
	for n := range s.Properties {
		if full || req[n] {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	out := M{}
	for _, n := range names {
		if v := r.body(s.Properties[n], n, full, row, depth+1); v != nil {
			out[n] = v
		}
	}
	return out
}

func (r *OpenAPIRunner) array(s *JSchema, field string, full bool, row, depth int) any {
	n := 1
	if full {
		n = 3
	}
	if s.MaxItems != nil && *s.MaxItems < n {
		n = *s.MaxItems
	}
	if it := r.resolve(s.Items); it != nil && it.Type == "string" {
		if ids := r.Reg.lookup(field); len(ids) > 0 {
			return ids[:min(n, len(ids))]
		}
	}
	arr := []any{}
	for i := 0; i < n; i++ {
		if v := r.body(s.Items, strings.TrimSuffix(field, "s"), full, row+i, depth+1); v != nil {
			arr = append(arr, v)
		}
	}
	return arr
}

func numberFor(s *JSchema, field string, row int) any {
	x := 1.0 + float64(row%5)
	if s.Minimum != nil && x < *s.Minimum {
		x = *s.Minimum
	}
	if s.Maximum != nil && x > *s.Maximum {
		x = *s.Maximum
	}
	if strings.Contains(field, "port") {
		x = 443
	}
	if s.Type == kInteger {
		return int64(x)
	}
	return x
}

func (r *OpenAPIRunner) str(s *JSchema, field string, full bool, row int) any {
	if strings.HasSuffix(field, "_id") || field == "id" {
		if ids := r.Reg.lookup(field); len(ids) > 0 {
			return ids[row%len(ids)]
		}
	}
	if e := r.ColEnums[field]; len(e) > 0 {
		return e[row%len(e)]
	}
	switch s.Format {
	case "date-time":
		return time.Now().UTC().Add(time.Duration(row+1) * 24 * time.Hour).Format(time.RFC3339)
	case kDate:
		return time.Now().UTC().Add(time.Duration(row+1) * 24 * time.Hour).Format("2006-01-02")
	case udtUUID:
		return r.S.fakeUUID(field, row)
	case kEmail:
		return Email(modAPI, row)
	case "uri", "url":
		return fmt.Sprintf("https://%s/seedfull", Host(modAPI, row))
	}
	maxLen := 0
	if s.MaxLength != nil {
		maxLen = *s.MaxLength
	}
	style := StylePlain
	if full {
		style = StyleEdge
	}
	vg := &ValueGen{Seed: r.S.O.Seed, Now: time.Now().UTC()}
	v := vg.text(Gen{Table: modAPI, Col: &Column{Name: field, UDT: kText, MaxLen: maxLen}, Row: row, Style: style}, !full)
	str, _ := v.(string)
	if s.MinLength != nil && len([]rune(str)) < *s.MinLength {
		str += strings.Repeat("x", *s.MinLength-len([]rune(str)))
	}
	if str == "" || strings.TrimSpace(str) == "" {
		str = "seedfull-" + field
	}
	return str
}

// pathFor fills the path parameters, or returns "" when one has no value.
func (r *OpenAPIRunner) pathFor(o *Operation, row int) string {
	p := o.Path
	for _, prm := range o.Parameters {
		if prm.In != kPath {
			continue
		}
		var v string
		switch {
		case prm.Name == scopeTenant || prm.Name == "tenant_slug" || prm.Name == "slug" && strings.HasPrefix(o.Path, "/tenants"):
			v = r.Slug
		case len(prm.Enum) > 0:
			v = fmt.Sprint(prm.Enum[row%len(prm.Enum)])
		default:
			coll := collectionOf(o.Path, prm.Name)
			ids := r.Reg.lookup(coll)
			if len(ids) == 0 {
				ids = r.Reg.lookup(prm.Name)
			}
			if len(ids) == 0 {
				return ""
			}
			v = ids[row%len(ids)]
		}
		p = strings.ReplaceAll(p, "{"+prm.Name+"}", v)
	}
	if strings.Contains(p, "{") {
		return ""
	}
	return p
}

// prefetch lists every parameterless collection to learn existing ids.
func (r *OpenAPIRunner) prefetch(ctx context.Context) {
	paths := make([]string, 0, len(r.Spec.Paths))
	for p := range r.Spec.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if _, ok := r.Spec.Paths[p]["get"]; !ok {
			continue
		}
		if strings.Contains(strings.ReplaceAll(p, "{tenant}", ""), "{") || reOpDenied.MatchString(p) {
			continue
		}
		path := strings.ReplaceAll(p, "{tenant}", r.Slug)
		var out any
		if err := r.C.Do(ctx, http.MethodGet, path, nil, &out, true, nil); err != nil {
			continue
		}
		coll := strings.Trim(strings.ReplaceAll(p, "/tenants/{tenant}/", ""), "/")
		for _, id := range idsIn(out, 0) {
			r.Reg.add(coll, id)
		}
	}
}

// idsIn collects "id" values of the first list of objects in v.
func idsIn(v any, depth int) []string {
	if depth > 3 {
		return nil
	}
	switch x := v.(type) {
	case []any:
		var out []string
		for _, e := range x {
			if m, ok := e.(map[string]any); ok {
				if id, ok := m["id"].(string); ok {
					out = append(out, id)
				} else if id, ok := m["user_id"].(string); ok {
					out = append(out, id)
				}
			}
			if len(out) >= 50 {
				break
			}
		}
		return out
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if ids := idsIn(x[k], depth+1); len(ids) > 0 {
				return ids
			}
		}
	}
	return nil
}

var reOneOf = regexp.MustCompile(`(?i)(?:one of|must be|allowed(?: values)?|expected)[:\s]+\[?([a-z0-9_.:/ ,|'"-]{3,400})`)

// Run calls every allowed write operation twice (minimal, then full).
func (r *OpenAPIRunner) Run(ctx context.Context) (int, error) {
	f, err := os.OpenFile(filepath.Join(r.S.O.StateDir, "api-ops.jsonl"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	r.out = f
	defer func() { _ = f.Close() }()
	r.Stats = map[string]int{}
	for coll, ids := range r.S.Created {
		for _, id := range ids {
			r.Reg.add(coll, id)
		}
	}
	r.prefetch(ctx)
	// writes: a per-endpoint limit with a long window is recorded, not waited out
	r.C.Retries429, r.C.MaxWait = 1, 5*time.Second
	defer func() { r.C.Retries429, r.C.MaxWait = 0, 0 }()
	ok := 0
	for _, o := range r.Spec.Operations() {
		if opDenied(o) {
			r.record(o, "", "denied", 0, "")
			continue
		}
		var bodySchema *JSchema
		for _, p := range o.Parameters {
			if p.In == kBody {
				bodySchema = p.Schema
			}
		}
		for vi, full := range []bool{false, true} {
			path := r.pathFor(o, vi)
			if path == "" {
				r.record(o, "", "no-path-id", 0, "")
				break
			}
			var body any = M{}
			if bodySchema != nil {
				body = r.body(bodySchema, "", full, vi, 0)
			}
			if r.call(ctx, o, path, body, full) {
				ok++
			}
		}
	}
	r.S.logf("openapi: %v", r.Stats)
	return ok, nil
}

func (r *OpenAPIRunner) call(ctx context.Context, o *Operation, path string, body any, full bool) bool {
	variant := "min"
	if full {
		variant = "full"
	}
	r.C.Step = "openapi " + o.Method + " " + o.Path
	var out any
	err := r.C.Do(ctx, o.Method, path, body, &out, true, nil)
	if err == nil {
		r.record(o, path, variant, 200, "")
		if o.Method == http.MethodPost {
			r.captureID(o, out)
		}
		return true
	}
	var ae *APIError
	if !asAPIError(err, &ae) {
		r.record(o, path, variant, -1, err.Error())
		return false
	}
	if ae.Status == http.StatusBadRequest || ae.Status == http.StatusUnprocessableEntity {
		for _, b2 := range r.retryBodies(body, ae.Body) {
			if err2 := r.C.Do(ctx, o.Method, path, b2, &out, true, nil); err2 == nil {
				r.record(o, path, variant+"-retry", 200, "")
				if o.Method == http.MethodPost {
					r.captureID(o, out)
				}
				return true
			}
		}
	}
	r.record(o, path, variant, ae.Status, ae.Body)
	if ae.Status >= 500 {
		r.S.Log.Record(r.C.Step, o.Method, path, ae.Status, ae.Body, body)
	}
	return false
}

// applyAllowed sets the field named in a validation message to its first
// allowed value. Returns the new body and whether it changed.
func applyAllowed(body any, msg, allowed string) (any, bool) {
	m, ok := body.(M)
	if !ok {
		return body, false
	}
	vals := strings.FieldsFunc(allowed, func(r rune) bool { return r == ',' || r == '|' || r == ' ' || r == '\'' || r == '"' })
	if len(vals) == 0 {
		return body, false
	}
	lower := strings.ToLower(msg)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, k := range keys {
		if strings.Contains(lower, strings.ToLower(k)) {
			out := M{}
			for kk, vv := range m {
				out[kk] = vv
			}
			out[k] = vals[0]
			return out, true
		}
	}
	return body, false
}

func asAPIError(err error, target **APIError) bool {
	ae, ok := err.(*APIError) //nolint:errorlint // Do returns *APIError unwrapped
	if ok {
		*target = ae
	}
	return ok
}

func (r *OpenAPIRunner) record(o *Operation, path, variant string, status int, body string) {
	class := "denied"
	switch {
	case variant == "denied":
	case variant == "no-path-id":
		class = "no-path-id"
	case status >= 200 && status < 300:
		class = "2xx"
	case status >= 500:
		class = "5xx"
	case status > 0:
		class = strconv.Itoa(status)
	default:
		class = "transport"
	}
	r.Stats[class]++
	line, _ := json.Marshal(M{kMethod: o.Method, "op": o.Path, kPath: path, "variant": variant, kStatus: status, "summary": o.Summary, kBody: Truncate(body, 400)})
	_, _ = r.out.Write(append(line, '\n'))
}

// captureID remembers the id a create returned (top level or under "data").
func (r *OpenAPIRunner) captureID(o *Operation, out any) {
	coll := strings.Trim(strings.ReplaceAll(o.Path, "/tenants/{tenant}/", ""), "/")
	if strings.Contains(coll, "{") {
		return
	}
	m, ok := out.(map[string]any)
	if !ok {
		return
	}
	if d, ok := m["data"].(map[string]any); ok {
		m = d
	}
	if id, ok := m["id"].(string); ok {
		r.Reg.add(coll, id)
	}
}

// retryBodies proposes up to three corrected bodies for a validation refusal:
// the allowed values the message lists, else other vocabulary values of the
// field the message names.
func (r *OpenAPIRunner) retryBodies(body any, msg string) []any {
	m, ok := body.(M)
	if !ok {
		return nil
	}
	if mm := reOneOf.FindStringSubmatch(msg); mm != nil {
		if b2, changed := applyAllowed(body, msg, mm[1]); changed {
			return []any{b2}
		}
	}
	lower := strings.ToLower(msg)
	var out []any
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vals := r.ColEnums[k]
		named := strings.Contains(lower, k) || strings.Contains(lower, strings.ReplaceAll(k, "_", " "))
		if len(vals) < 2 || !named {
			continue
		}
		for _, v := range vals {
			if len(out) == 3 {
				return out
			}
			if v == m[k] {
				continue
			}
			b2 := M{}
			for kk, vv := range m {
				b2[kk] = vv
			}
			b2[k] = v
			out = append(out, b2)
		}
	}
	return out
}
