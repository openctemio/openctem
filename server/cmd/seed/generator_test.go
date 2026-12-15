package main

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestCheckSlugRefusesNonSyntheticTenants(t *testing.T) {
	for _, ok := range []string{"seedfull-synthetic", "seedfull-volume", "seedfull-peer-2"} {
		if err := CheckSlug(ok); err != nil {
			t.Errorf("CheckSlug(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"", "acme", "seedfull", "seedfull-", "prod-seedfull-x", "seedfull-UPPER", "seedfull-a;drop", "system"} {
		if err := CheckSlug(bad); err == nil {
			t.Errorf("CheckSlug(%q) = nil, want refusal", bad)
		}
	}
}

func TestCheckDBURLLoopbackOnly(t *testing.T) {
	ok := []string{
		"postgres://u:p@127.0.0.1:5432/db", "postgres://u:p@localhost/db", "postgresql://u@[::1]:5432/db",
		"host=127.0.0.1 dbname=x", "host=/var/run/postgresql dbname=x", "dbname=x",
	}
	for _, u := range ok {
		if err := CheckDBURL(u, false); err != nil {
			t.Errorf("CheckDBURL(%q) = %v", u, err)
		}
	}
	bad := []string{"postgres://u:p@db.example.com/db", "postgres://u:p@10.0.0.5/db", "host=203.0.113.7 dbname=x"}
	for _, u := range bad {
		if err := CheckDBURL(u, false); err == nil {
			t.Errorf("CheckDBURL(%q) = nil, want refusal", u)
		}
		if err := CheckDBURL(u, true); err != nil {
			t.Errorf("CheckDBURL(%q, allow) = %v", u, err)
		}
	}
}

func TestGeneratedAddressesAndNamesAreSynthetic(t *testing.T) {
	for i := 0; i < 2000; i++ {
		for _, s := range []string{IPv4(i), IPv6(i)} {
			a, err := netip.ParseAddr(s)
			if err != nil || !IsDocAddress(a) {
				t.Fatalf("address %q (i=%d) is not in a documentation range", s, i)
			}
		}
		for _, h := range []string{Host("h", i), strings.Split(Email("x", i), "@")[1], assetName("domain", i), assetName("subdomain", i)} {
			if !IsSyntheticHost(h) {
				t.Fatalf("host %q (i=%d) is not a reserved name", h, i)
			}
		}
	}
	if IsSyntheticHost("example.com.evil.net") || IsSyntheticHost("notexample.com") {
		t.Fatal("suffix check is too loose")
	}
	if a := netip.MustParseAddr("8.8.8.8"); IsDocAddress(a) {
		t.Fatal("public address accepted")
	}
}

func TestValuesAreDeterministic(t *testing.T) {
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	g1 := &ValueGen{Seed: 1, Now: now}
	g2 := &ValueGen{Seed: 1, Now: now}
	cols := []*Column{
		{Name: "name", UDT: "varchar", MaxLen: 255},
		{Name: "id", UDT: "uuid"},
		{Name: "metadata", UDT: "jsonb", Default: "'{}'::jsonb"},
		{Name: "created_at", UDT: "timestamptz"},
		{Name: "score", UDT: "numeric"},
		{Name: "tags", UDT: "_text"},
	}
	for row := 0; row < 20; row++ {
		for _, c := range cols {
			for _, st := range []Style{StyleMax, StyleMin, StyleEdge, StylePlain} {
				a := g1.Value(Gen{Table: "t", Col: c, Row: row, Style: st})
				b := g2.Value(Gen{Table: "t", Col: c, Row: row, Style: st})
				if a != b {
					t.Fatalf("%s row %d style %d: %v != %v", c.Name, row, st, a, b)
				}
			}
		}
	}
}

func TestValuesRespectConstraints(t *testing.T) {
	g := &ValueGen{Seed: 7, Now: time.Now().UTC()}
	min5, max9 := 5.0, 9.0
	cases := []*Column{
		{Name: "title", UDT: "varchar", MaxLen: 40},
		{Name: "note", UDT: "text", CheckMx: 12},
		{Name: "status", UDT: "text", Enum: []string{"open", "closed"}},
		{Name: "level", UDT: "int4", Min: &min5, Max: &max9},
		{Name: "cve_id", UDT: "text", Pattern: `^CVE-[0-9]{4}-[0-9]{4,19}$`},
		{Name: "kind", UDT: "text", Pattern: `^[a-z_]{1,32}\.(v[0-9]{1,3}|legacy)$`},
	}
	for row := 0; row < 30; row++ {
		for attempt := 0; attempt < 3; attempt++ {
			for _, st := range []Style{StyleMax, StyleMin, StyleEdge, StylePlain} {
				for _, c := range cases {
					v := g.Value(Gen{Table: "t", Col: c, Row: row, Attempt: attempt, Style: st})
					if v == nil {
						continue // nullable column left NULL
					}
					s, _ := v.(string)
					switch {
					case c.MaxLen > 0 && utf8.RuneCountInString(s) > c.MaxLen:
						t.Fatalf("%s: %d runes > %d", c.Name, utf8.RuneCountInString(s), c.MaxLen)
					case c.CheckMx > 0 && utf8.RuneCountInString(s) > c.CheckMx:
						t.Fatalf("%s: %d runes > check %d", c.Name, utf8.RuneCountInString(s), c.CheckMx)
					case len(c.Enum) > 0 && s != c.Enum[0] && s != c.Enum[1]:
						t.Fatalf("%s: %q not in enum", c.Name, s)
					case c.Pattern != "" && !regexp.MustCompile(c.Pattern).MatchString(s):
						t.Fatalf("%s: %q does not match %s", c.Name, s, c.Pattern)
					case c.Name == "level" && (s < "5" || s > "9"):
						t.Fatalf("level %q out of range", s)
					}
				}
			}
		}
	}
}

// A rate column is a share in 0..1 and run counters never add up to more
// than their total, in every style and attempt.
func TestRatesAndRunCountersStayConsistent(t *testing.T) {
	g := &ValueGen{Seed: 7, Now: time.Now().UTC()}
	zero, one := 0.0, 1.0
	rate := &Column{Name: "detection_rate", UDT: "numeric", NotNull: true}
	checked := &Column{Name: "prevention_rate", UDT: "numeric", NotNull: true, Min: &zero, Max: &one}
	total := &Column{Name: "total_runs", UDT: "int4", NotNull: true, Min: &zero}
	parts := []*Column{
		{Name: "successful_runs", UDT: "int4", NotNull: true, Min: &zero},
		{Name: "failed_runs", UDT: "int4", NotNull: true, Min: &zero},
		{Name: "partial_runs", UDT: "int4", NotNull: true},
		{Name: "blocked_runs", UDT: "int4", NotNull: true},
	}
	num := func(c *Column, row, attempt int, st Style) float64 {
		s, _ := g.Value(Gen{Table: "t", Col: c, Row: row, Attempt: attempt, Style: st}).(string)
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			t.Fatalf("%s: %q is not a number", c.Name, s)
		}
		return f
	}
	for row := 0; row < 60; row++ {
		for attempt := 0; attempt < 3; attempt++ {
			for _, st := range []Style{StyleMax, StyleMin, StyleEdge, StylePlain} {
				for _, c := range []*Column{rate, checked} {
					if r := num(c, row, attempt, st); r < 0 || r > 1 {
						t.Fatalf("%s = %v, want 0..1 (row %d style %d)", c.Name, r, row, st)
					}
				}
				sum := 0.0
				for _, c := range parts {
					sum += num(c, row, attempt, st)
				}
				if tot := num(total, row, attempt, st); sum > tot {
					t.Fatalf("parts %v > total_runs %v (row %d style %d)", sum, tot, row, st)
				}
			}
		}
	}
}

func TestEveryEnumValueIsUsed(t *testing.T) {
	g := &ValueGen{Seed: 3, Now: time.Now()}
	c := &Column{Name: "status", UDT: "text", NotNull: true, Enum: []string{"a", "b", "c", "d", "e"}}
	seen := map[any]bool{}
	for row := 0; row < len(c.Enum); row++ {
		seen[g.Value(Gen{Col: c, Row: row, Style: StyleEdge})] = true
	}
	if len(seen) != len(c.Enum) {
		t.Fatalf("rows covered %d of %d enum values", len(seen), len(c.Enum))
	}
}

func TestEdgeTextsCoverTheRiskyShapes(t *testing.T) {
	all := strings.Join(EdgeTexts, "\n")
	for _, want := range []string{"<script>", "DROP TABLE", "\u200b", "🔥", "خادم", "Tiếng Việt", "{{"} {
		if !strings.Contains(strings.ToLower(all), strings.ToLower(want)) {
			t.Errorf("edge corpus lacks %q", want)
		}
	}
	if got := utf8.RuneCountInString(MaxText(255)); got != 255 {
		t.Errorf("MaxText(255) = %d runes", got)
	}
}

func TestApplyCheckParsesCommonShapes(t *testing.T) {
	tb := &Table{Name: "x", Columns: []*Column{{Name: "status"}, {Name: "kind"}, {Name: "evidence"}, {Name: "port"}, {Name: "cve_id"}, {Name: "env"}, {Name: "reasons"}}}
	for _, def := range []string{
		`CHECK (((status)::text = ANY ((ARRAY['planning'::character varying, 'in_progress'::character varying])::text[])))`,
		`CHECK ((kind = ANY (ARRAY['personal'::text, 'organization'::text])))`,
		`CHECK ((length(evidence) <= 512))`,
		`CHECK (((port >= 0) AND (port <= 65535)))`,
		`CHECK ((cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,19}$'::text))`,
		`CHECK (((env IS NULL) OR ((env)::text = ANY (ARRAY[('production'::character varying)::text, ('dr'::character varying)::text]))))`,
		`CHECK (((reasons <@ ARRAY['a'::text, 'b'::text]) AND (cardinality(reasons) <= 6)))`,
	} {
		applyCheck(tb, def)
	}
	eq := func(a, b []string) bool { return strings.Join(a, ",") == strings.Join(b, ",") }
	if !eq(tb.Col("status").Enum, []string{"planning", "in_progress"}) {
		t.Errorf("status enum = %v", tb.Col("status").Enum)
	}
	if !eq(tb.Col("kind").Enum, []string{"personal", "organization"}) {
		t.Errorf("kind enum = %v", tb.Col("kind").Enum)
	}
	if !eq(tb.Col("env").Enum, []string{"production", "dr"}) {
		t.Errorf("env enum = %v", tb.Col("env").Enum)
	}
	if tb.Col("evidence").CheckMx != 512 {
		t.Errorf("evidence max = %d", tb.Col("evidence").CheckMx)
	}
	if p := tb.Col("port"); p.Min == nil || *p.Min != 0 || p.Max == nil || *p.Max != 65535 {
		t.Errorf("port range = %v..%v", p.Min, p.Max)
	}
	if tb.Col("cve_id").Pattern == "" {
		t.Error("cve_id pattern not parsed")
	}
	if r := tb.Col("reasons"); !r.Subset || !eq(r.Enum, []string{"a", "b"}) {
		t.Errorf("reasons subset = %v %v", r.Subset, r.Enum)
	}
}

func TestGenFromRegex(t *testing.T) {
	for _, p := range []string{
		`^CVE-[0-9]{4}-[0-9]{4,19}$`, `^[A-Z][A-Z0-9_]{0,31}(:[A-Za-z0-9][A-Za-z0-9_.-]{0,63})?$`,
		`^sha256:[0-9a-f]{64}$`, `^[a-z0-9:/_-]{1,48}$`, `^(alpha|beta)-[0-9]+$`,
	} {
		for v := 0; v < 5; v++ {
			s := GenFromRegex(p, v)
			if s == "" || !regexp.MustCompile(p).MatchString(s) {
				t.Errorf("GenFromRegex(%q, %d) = %q", p, v, s)
			}
		}
	}
}

func TestTopoOrderPutsParentsFirst(t *testing.T) {
	s := &Schema{Tables: map[string]*Table{
		"findings": {Name: "findings", FKs: []ForeignKey{{RefTable: "assets"}, {RefTable: "findings"}}},
		"assets":   {Name: "assets", FKs: []ForeignKey{{RefTable: "tenants"}}},
		"tenants":  {Name: "tenants"},
		"a":        {Name: "a", FKs: []ForeignKey{{RefTable: "b"}}},
		"b":        {Name: "b", FKs: []ForeignKey{{RefTable: "a"}}},
	}}
	order := topoOrder(s)
	pos := map[string]int{}
	for i, n := range order {
		pos[n] = i
	}
	if len(order) != 5 || pos["tenants"] > pos["assets"] || pos["assets"] > pos["findings"] {
		t.Fatalf("order = %v", order)
	}
}

func TestExcludedTablesAreNeverFilled(t *testing.T) {
	f := &Filler{}
	for _, n := range []string{"tenants", "users", "sessions", "refresh_tokens", "notification_outbox", "ingest_jobs", "vuln_match_queue", "schema_migrations", "user_mfa_challenges"} {
		if f.Excluded(&Table{Name: n}) == "" {
			t.Errorf("%s should be excluded", n)
		}
	}
	for _, n := range []string{"assets", "findings", "finding_comments", "audit_logs"} {
		if why := f.Excluded(&Table{Name: n}); why != "" {
			t.Errorf("%s excluded: %s", n, why)
		}
	}
}

func TestOpDeniedKeepsLockoutAndDestructiveCallsOut(t *testing.T) {
	deny := []string{"/organization/delete", "/users/{id}/suspend", "/me/password", "/auth/step-up", "/organization/sso/providers",
		"/scim-tokens", "/members/{id}/offboard", "/api-keys/{id}/rotate", "/organization/ownership/transfer", "/admin/tenants"}
	for _, p := range deny {
		if !opDenied(&Operation{Path: p}) {
			t.Errorf("%s should be denied", p)
		}
	}
	for _, p := range []string{"/assets", "/findings/{id}/status", "/findings/{id}/comments", "/pentest/campaigns", "/scans"} {
		if opDenied(&Operation{Path: p}) {
			t.Errorf("%s should be allowed", p)
		}
	}
}

func TestCollectionOfAndRegistry(t *testing.T) {
	if got := collectionOf("/pentest/campaigns/{id}/findings", "id"); got != "pentest/campaigns" {
		t.Errorf("collectionOf = %q", got)
	}
	if got := collectionOf("/assets/{id}/services/{service_id}", "service_id"); got != "services" {
		t.Errorf("collectionOf nested = %q", got)
	}
	r := &IDRegistry{ids: map[string][]string{}}
	r.add("assets", "a1")
	r.add("assets", "a1")
	r.add("pentest/campaigns", "c1")
	r.add("policies", "p1")
	if got := r.lookup("asset_id"); len(got) != 1 || got[0] != "a1" {
		t.Errorf("lookup asset_id = %v", got)
	}
	if got := r.lookup("campaign_id"); len(got) != 1 {
		t.Errorf("lookup campaign_id = %v", got)
	}
	if got := r.lookup("policy_id"); len(got) != 1 {
		t.Errorf("lookup policy_id = %v", got)
	}
}

func TestParseSpecDropsStrayHostLines(t *testing.T) {
	raw := "basePath: /api/v1\nhost: 127.0.0.1:1\ndefinitions:\n  X:\n    description: |-\n      first line\nhost: 127.0.0.1:1\n      address), second\n    type: object\npaths: {}\n"
	s, err := ParseSpec([]byte(raw))
	if err != nil {
		t.Fatalf("ParseSpec: %v", err)
	}
	if s.Definitions["X"] == nil || !strings.Contains(s.Definitions["X"].Description, "second") {
		t.Fatalf("definition lost: %+v", s.Definitions["X"])
	}
}

func TestTOTPKnownVector(t *testing.T) {
	// RFC 6238 appendix B, SHA-1 secret "12345678901234567890", T=59s -> 94287082 (8 digits); 6 digits: 287082
	got, err := totpAt("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59/30)
	if err != nil || got != "287082" {
		t.Fatalf("totpAt = %q, %v", got, err)
	}
}

func TestMaskSecrets(t *testing.T) {
	m := maskSecrets(map[string]any{"password": "p", "nested": map[string]any{"api_key": "k", "name": "n"}, "code": "123456"}).(map[string]any)
	if m["password"] != "***" || m["code"] != "***" || m["nested"].(map[string]any)["api_key"] != "***" || m["nested"].(map[string]any)["name"] != "n" {
		t.Fatalf("masked = %v", m)
	}
}

func TestNonSyntheticMembersAreRefused(t *testing.T) {
	ok := []string{"owner@seedfull.example.com", "svc-1@service-accounts.invalid", "a@b.example.org", "x@y.test"}
	if bad := nonSynthetic(ok); len(bad) != 0 {
		t.Fatalf("synthetic addresses refused: %v", bad)
	}
	bad := nonSynthetic([]string{"someone@mail.not-reserved.zz", "a@example.com.evil.net", "no-at-sign", "ok@example.com"})
	if len(bad) != 3 {
		t.Fatalf("nonSynthetic = %v, want 3", bad)
	}
}

func TestGeneratedValuesNeverMarkAPlatformRow(t *testing.T) {
	v := &ValueGen{Seed: 1, Now: time.Now()}
	for _, name := range []string{"is_system", "is_system_template", "is_builtin", "builtin", "is_global", "is_shared", "is_platform_job"} {
		for row := 0; row < 6; row++ {
			for _, style := range []Style{StyleMax, StyleMin, StyleEdge, StylePlain} {
				got := v.Value(Gen{Table: "x", Col: &Column{Name: name, UDT: udtBool, NotNull: true}, Row: row, Style: style})
				if got != "false" {
					t.Fatalf("%s row %d style %d = %v, want false", name, row, style, got)
				}
			}
		}
	}
	for row := 0; row < 6; row++ {
		def := &Column{Name: "is_default", UDT: udtBool, NotNull: true}
		if got := v.Value(Gen{Table: "x", Col: def, Row: row, SystemKind: true}); got != "false" {
			t.Fatalf("is_default on a table with system rows = %v, want false", got)
		}
	}
	enums := map[string][]string{"scope_kind": {"instance", "organization"}}
	for row := 0; row < 8; row++ {
		for _, c := range []*Column{
			{Name: "scope", UDT: "varchar", NotNull: true, Enum: []string{"instance", "organization"}},
			{Name: "scope", UDT: "varchar", NotNull: true, Enum: []string{"platform", "tenant"}},
			{Name: "scope", UDT: "scope_kind", NotNull: true},
			{Name: "visibility", UDT: kText, NotNull: true},
		} {
			got := v.Value(Gen{Table: "x", Col: c, Row: row, Attempt: row % 3, Enums: enums})
			if s, _ := got.(string); platformMarkers[s] {
				t.Fatalf("%s (%v) row %d = %q: a platform marker", c.Name, c.Enum, row, s)
			}
		}
	}
	if !hasSystemFlag(&Table{Columns: []*Column{{Name: "is_system", UDT: udtBool}}}) || hasSystemFlag(&Table{Columns: []*Column{{Name: "is_public", UDT: udtBool}}}) {
		t.Fatal("hasSystemFlag")
	}
}

func TestParentRowsOfATableWithoutTenantAreTheTenantsOnly(t *testing.T) {
	tenantChild := &Table{Name: "custom_rules", HasTenant: true}
	bareChild := &Table{Name: "role_permissions"}
	parent := &Table{Name: "roles", HasTenant: true}
	if w, _ := parentWhere(tenantChild, parent, ""); !strings.Contains(w, "IS NULL") {
		t.Errorf("a child with its own tenant may point at a platform row: %s", w)
	}
	if w, _ := parentWhere(bareChild, parent, ""); strings.Contains(w, "NULL") || w != "x.tenant_id = $1" {
		t.Errorf("a child without a tenant must point at the tenant's rows only: %s", w)
	}
	if w, bind := parentWhere(bareChild, &Table{Name: "permissions"}, ""); w != "true" || bind {
		t.Errorf("platform-wide parent: %s %v", w, bind)
	}
}
