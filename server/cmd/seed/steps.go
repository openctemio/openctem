package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/google/uuid"
)

func init() {
	apiSteps = append(apiSteps,
		Step{Order: 10, Name: "people", Run: stepPeople},
		Step{Order: 20, Name: "assets-every-type", Run: stepAssets},
		Step{Order: 90, Name: "openapi-writes", Run: stepOpenAPI},
	)
}

func (s *Seeder) fakeUUID(field string, row int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d/%s/%d", s.O.Seed, field, row)))
	u, _ := uuid.FromBytes(sum[:16])
	return u.String()
}

// stepPeople invites one person per role and edge-case name; each joins the
// way real people do (invitation, sign-up with its token, sign-in, accept).
func stepPeople(ctx context.Context, s *Seeder) (int, error) {
	c := s.owner
	var roles struct {
		Roles []struct{ ID, Slug string } `json:"roles"`
	}
	if err := c.Do(ctx, http.MethodGet, "/roles", nil, &roles, false, nil); err != nil {
		return 0, err
	}
	roleID := map[string]string{}
	for _, r := range roles.Roles {
		roleID[r.Slug] = r.ID
	}
	n := 0
	tid := s.state[s.O.TenantSlug]
	for _, p := range people {
		cr := s.Creds.Users[p.Email]
		if cr == nil || cr.Password == "" {
			if roleID[p.Role] == "" {
				return n, fmt.Errorf("role %s not found", p.Role)
			}
			inv, err := c.Post(ctx, "/tenants/"+s.O.TenantSlug+"/invitations", M{kEmail: p.Email, "role_ids": []string{roleID[p.Role]}})
			if err != nil {
				continue
			}
			tok, _ := inv[kToken].(string)
			if tok == "" {
				continue
			}
			pw := GenPassword()
			if _, err := s.client("people").Post(ctx, "/auth/register", M{kEmail: p.Email, kName: p.Name, kPassword: pw, "invitation_token": tok}); err != nil {
				continue
			}
			cr = &Cred{Password: pw, Name: p.Name, InviteToken: tok}
			s.Creds.Users[p.Email] = cr
			_ = s.Creds.Save()
		}
		pc, res, err := s.login(ctx, p.Email, "")
		if err != nil {
			continue
		}
		if inTenants(res, tid) {
			n++
			continue
		}
		if cr.InviteToken == "" {
			continue
		}
		if err := pc.Do(ctx, http.MethodPost, "/invitations/accept-with-refresh", M{kToken: cr.InviteToken, kRefreshToken: pc.Refresh}, nil, true, nil); err != nil {
			// an organization that requires 2FA asks for a new sign-in, which enrolls it
			if pc, _, err = s.login(ctx, p.Email, ""); err == nil {
				err = pc.Do(ctx, http.MethodPost, "/invitations/accept-with-refresh", M{kToken: cr.InviteToken, kRefreshToken: pc.Refresh}, nil, false, nil)
			}
			if err != nil {
				continue
			}
		}
		n++
	}
	// pending invitations (never accepted)
	for i, role := range []string{roleMember, roleViewer, roleAdmin} {
		_, _ = c.Post(ctx, "/tenants/"+s.O.TenantSlug+"/invitations", M{kEmail: Email("pending-"+role, i), "role_ids": []string{roleID[role]}})
	}
	return n, nil
}

func inTenants(res M, tid string) bool {
	ts, _ := res[tblTenants].([]any)
	for _, x := range ts {
		if m, ok := x.(M); ok && m["id"] == tid {
			return true
		}
	}
	return false
}

// assetName returns a name that fits the asset type.
func assetName(typ string, i int) string {
	switch {
	case typ == "domain":
		return fmt.Sprintf("seedfull-%d.example.com", i)
	case typ == "subdomain":
		return fmt.Sprintf("api%d.seedfull-%d.example.org", i, i)
	case strings.Contains(typ, "ip"):
		if i%2 == 1 {
			return IPv6(i)
		}
		return IPv4(i + 10)
	case strings.Contains(typ, "network") || strings.Contains(typ, "subnet") || strings.Contains(typ, "range"):
		return "198.51.100.0/24"
	case strings.Contains(typ, "certificate"):
		return fmt.Sprintf("CN=www%d.example.net", i)
	case strings.Contains(typ, "repo"):
		return fmt.Sprintf("git.example.com/seedfull/repo-%d", i)
	case strings.Contains(typ, "service"):
		return fmt.Sprintf("%s:443/tcp", IPv4(i+20))
	case strings.Contains(typ, "web") || strings.Contains(typ, "application") || strings.Contains(typ, modAPI):
		return fmt.Sprintf("https://app%d.example.com", i)
	case strings.Contains(typ, "host"):
		return fmt.Sprintf("host-%d.corp.example.net", i)
	}
	return fmt.Sprintf("seedfull-%s-%d", strings.ReplaceAll(typ, "_", "-"), i)
}

// stepAssets creates an asset of every type and sub-type in the registry,
// one with every attribute filled and edge-case text, one minimal.
func stepAssets(ctx context.Context, s *Seeder) (int, error) {
	var reg struct {
		Types []struct {
			Type       string `json:"type"`
			SubTypes   []any  `json:"sub_types"`
			Attributes []struct {
				Name string `json:"name"`
				Type string `json:"type"`
			} `json:"attributes"`
		} `json:"types"`
	}
	if err := s.owner.Do(ctx, http.MethodGet, "/asset-types", nil, &reg, false, nil); err != nil {
		return 0, err
	}
	crit := s.colEnum("criticality")
	expo := s.colEnum("exposure")
	n, i := 0, 0
	for _, t := range reg.Types {
		subs := []string{""}
		for _, st := range t.SubTypes {
			switch x := st.(type) {
			case string:
				subs = append(subs, x)
			case map[string]any:
				if v, ok := x["sub_type"].(string); ok {
					subs = append(subs, v)
				} else if v, ok := x["id"].(string); ok {
					subs = append(subs, v)
				}
			}
		}
		for _, sub := range subs {
			for _, full := range []bool{false, true} {
				i++
				body := M{kName: assetName(t.Type, i), kType: t.Type, "criticality": pick(crit, i, "medium")}
				if sub != "" {
					body["sub_type"] = sub
				}
				if full {
					props := M{}
					for ai, a := range t.Attributes {
						if !reservedProps[a.Name] {
							props[a.Name] = attrValue(a.Type, a.Name, i+ai)
						}
					}
					body["properties"] = props
					body[kDescription] = EdgeText(i, 1000)
					body["tags"] = []string{seedWord, "máy-chủ-chính", "生产", "tag-" + fmt.Sprint(i)}
					body["exposure"] = pick(expo, i, "public")
					body["owner_ref"] = Email("owner", i)
				}
				var out M
				err := s.owner.Do(ctx, http.MethodPost, "/assets", body, &out, true, nil)
				var ae *APIError
				switch {
				case err == nil:
					n++
					s.remember(tblAssets, idOf(out))
				case asAPIError(err, &ae) && ae.Status == http.StatusConflict:
					n++ // created by an earlier run
				default:
					if asAPIError(err, &ae) {
						s.Log.Record("assets-every-type", http.MethodPost, "/assets", ae.Status, ae.Body, body)
					}
				}
			}
		}
	}
	return n, nil
}

func pick(vals []string, i int, def string) string {
	if len(vals) == 0 {
		return def
	}
	return vals[i%len(vals)]
}

func attrValue(typ, name string, i int) any {
	switch typ {
	case kInt, kInteger, kNumber:
		if strings.Contains(name, "port") {
			return 443
		}
		return i % 100
	case "bool", "boolean":
		return i%2 == 0
	case "list", "array":
		if strings.Contains(name, "ip") {
			return []string{IPv4(i), IPv6(i)}
		}
		return []string{"seedfull-a", Host("l", i)}
	case kDate, "datetime", udtTimestamp:
		return "2026-01-01T00:00:00Z"
	}
	vg := &ValueGen{}
	v := vg.text(Gen{Table: tblAssets, Col: &Column{Name: name, UDT: kText}, Row: i, Style: StylePlain}, true)
	return v
}

// colEnum returns the CHECK enumeration of a column name across tables.
func (s *Seeder) colEnum(name string) []string {
	if s.Schema == nil {
		return nil
	}
	return columnEnums(s.Schema)[name]
}

func columnEnums(sc *Schema) map[string][]string {
	out := map[string][]string{}
	names := sc.SortedNames()
	for _, tn := range names {
		for _, c := range sc.Tables[tn].Columns {
			if len(c.Enum) > 0 && !c.Subset {
				if _, ok := out[c.Name]; !ok {
					out[c.Name] = c.Enum
				}
			}
		}
	}
	// prefer the core tables' vocabularies for shared names
	for _, tn := range []string{tblFindings, tblAssets} {
		if t := sc.Tables[tn]; t != nil {
			for _, c := range t.Columns {
				if len(c.Enum) > 0 && !c.Subset {
					out[c.Name] = c.Enum
				}
			}
		}
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

// stepOpenAPI calls every allowed write operation of the served contract.
func stepOpenAPI(ctx context.Context, s *Seeder) (int, error) {
	raw, err := s.fetchSpec(ctx)
	if err != nil {
		return 0, err
	}
	spec, err := ParseSpec(raw)
	if err != nil {
		return 0, fmt.Errorf("spec: %w", err)
	}
	r := &OpenAPIRunner{S: s, C: s.owner, Spec: spec, Reg: &IDRegistry{ids: map[string][]string{}}, Slug: s.O.TenantSlug}
	if s.Schema != nil {
		r.ColEnums = columnEnums(s.Schema)
	}
	return r.Run(ctx)
}

func (s *Seeder) fetchSpec(ctx context.Context) ([]byte, error) {
	root := strings.TrimSuffix(strings.TrimSuffix(s.O.APIURL, "/"), "/api/v1")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, root+"/openapi.yaml", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.owner.Token)
	resp, err := s.owner.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /openapi.yaml: %d", resp.StatusCode)
	}
	return readAll(resp)
}

// reservedProps are asset properties only the platform sets (a 400 otherwise).
var reservedProps = map[string]bool{"discovery_source": true, "discovery_tool": true, "kind_source": true}
