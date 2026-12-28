package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Seeder runs the API steps: every write goes through the product's HTTP API
// so its validation, authorization and side effects run. Refusals are logged
// to errors.jsonl and the step moves on.
type Seeder struct {
	O      *ProfileOptions
	Log    *ErrorLog
	Creds  *Creds
	logf   func(string, ...any)
	state  map[string]string // tenant slug -> id
	owner  *Client           // owner of the full tenant, tenant token
	stepOK map[string]int
	stepKO map[string]int
	Schema *Schema // read-only: CHECK vocabularies for request fields
	// Created holds the ids the steps created, by collection path
	// ("findings", "pentest/campaigns"); later steps and the OpenAPI step use them.
	Created map[string][]string
}

// remember records an id created under a collection path.
func (s *Seeder) remember(coll, id string) {
	if id == "" {
		return
	}
	if s.Created == nil {
		s.Created = map[string][]string{}
	}
	s.Created[coll] = append(s.Created[coll], id)
}

// idsOf returns the ids created under a collection path.
func (s *Seeder) idsOf(coll string) []string { return s.Created[coll] }

// idOf returns the id field of an API answer (top level or under "data").
func idOf(m M) string {
	if d, ok := m["data"].(M); ok {
		m = d
	}
	id, _ := m["id"].(string)
	return id
}

// Synthetic accounts (all under seedfull.example.com).
const (
	ownerEmail = "owner@seedfull.example.com"
	adminEmail = "platform.admin@seedfull.example.com"
)

// People of the full tenant, one per role and edge case.
var people = []struct{ Email, Name, Role string }{
	{"admin.vi@seedfull.example.com", "Nguyễn Thị Quản Trị", roleAdmin},
	{"member.rtl@seedfull.example.com", "عضو الاختبار", roleMember},
	{"member.long@seedfull.example.com", MaxText(120), roleMember},
	{"member.emoji@seedfull.example.com", "Analyst 🔍 Emoji", roleMember},
	{"member.html@seedfull.example.com", `<b>Bold</b> "quoted" & amp`, roleMember},
	{"viewer@seedfull.example.com", "Viewer Read Only", roleViewer},
	{"viewer.min@seedfull.example.com", "V", roleViewer},
}

// NewSeeder builds the API seeder.
func NewSeeder(o *ProfileOptions, logf func(string, ...any)) *Seeder {
	TOTPStateFile = filepath.Join(o.StateDir, "totp-last.json")
	return &Seeder{O: o, Log: &ErrorLog{path: filepath.Join(o.StateDir, "errors.jsonl")}, logf: logf,
		state: map[string]string{}, stepOK: map[string]int{}, stepKO: map[string]int{}}
}

func (s *Seeder) client(step string) *Client {
	c := NewClient(s.O.APIURL, s.Log)
	c.Step = step
	return c
}

// login signs a person in (password, then TOTP enroll or verify) and returns
// a client holding a tenant token when tenantID is set.
func (s *Seeder) login(ctx context.Context, email, tenantID string) (*Client, M, error) {
	cr := s.Creds.Users[email]
	if cr == nil || cr.Password == "" {
		return nil, nil, fmt.Errorf("no password for %s", email)
	}
	c := s.client("login")
	res, err := c.Post(ctx, "/auth/login", M{kEmail: email, kPassword: cr.Password})
	if err != nil {
		return nil, nil, err
	}
	if b, _ := res["mfa_required"].(bool); b {
		if res, err = s.secondFactor(ctx, c, cr, res); err != nil {
			return nil, nil, err
		}
	}
	c.Refresh, _ = res[kRefreshToken].(string)
	if c.Refresh == "" {
		c.Refresh = c.cookies[kRefreshToken]
	}
	if tenantID != "" {
		if err := s.switchTenant(ctx, c, tenantID); err != nil {
			return nil, nil, err
		}
	}
	return c, res, nil
}

// secondFactor answers the sign-in's 2FA step: enrolment (first sign-in of
// an account an organization requires 2FA for) or verification.
func (s *Seeder) secondFactor(ctx context.Context, c *Client, cr *Cred, res M) (M, error) {
	mt, _ := res[kMFAToken].(string)
	if res["mfa_purpose"] != "enroll" {
		code, err := TOTP(cr.TOTPSecret)
		if err != nil {
			return nil, err
		}
		return c.Post(ctx, "/auth/mfa/verify", M{kMFAToken: mt, kCode: code})
	}
	setup, err := c.Post(ctx, "/auth/mfa/enroll/start", M{kMFAToken: mt})
	if err != nil {
		return nil, err
	}
	cr.TOTPSecret, _ = setup["secret"].(string)
	_ = s.Creds.Save()
	code, err := TOTP(cr.TOTPSecret)
	if err != nil {
		return nil, err
	}
	out, err := c.Post(ctx, "/auth/mfa/enroll/confirm", M{kMFAToken: mt, kCode: code})
	if err != nil {
		return nil, err
	}
	if rc, ok := out["recovery_codes"].([]any); ok {
		cr.Recovery = cr.Recovery[:0]
		for _, x := range rc {
			cr.Recovery = append(cr.Recovery, fmt.Sprint(x))
		}
		_ = s.Creds.Save()
	}
	return out, nil
}

func (s *Seeder) switchTenant(ctx context.Context, c *Client, tenantID string) error {
	tok, err := c.Post(ctx, "/auth/token", M{kRefreshToken: c.Refresh, colTenantID: tenantID})
	if err != nil {
		return err
	}
	c.Token, _ = tok["access_token"].(string)
	if r, _ := tok[kRefreshToken].(string); r != "" {
		c.Refresh = r
	} else if r := c.cookies[kRefreshToken]; r != "" {
		c.Refresh = r
	}
	return nil
}

// stepUp opens the step-up window (owner/admin acts).
func (s *Seeder) stepUp(ctx context.Context, c *Client, email string) error {
	cr := s.Creds.Users[email]
	if cr.TOTPSecret != "" {
		code, err := TOTP(cr.TOTPSecret)
		if err != nil {
			return err
		}
		_, err = c.Post(ctx, "/auth/step-up", M{"totp": code})
		return err
	}
	_, err := c.Post(ctx, "/auth/step-up", M{kPassword: cr.Password})
	return err
}

// adminSession signs the platform administrator into the console API,
// changes the temporary password on first use and elevates the session.
func (s *Seeder) adminSession(ctx context.Context) (*Client, error) {
	a := s.Creds.Admins[adminEmail]
	if a == nil {
		return nil, errors.New("no platform administrator credentials (run the bootstrap import)")
	}
	signIn := func() (*Client, error) {
		c := NewClient(s.O.AdminAPIURL, s.Log)
		c.Admin, c.Step = true, "admin-login"
		pw := a.Password
		if pw == "" {
			pw = a.TempPassword
		}
		r, err := c.Post(ctx, "/admin/auth/login", M{kEmail: adminEmail, kPassword: pw})
		if err != nil {
			return nil, err
		}
		if r[kStatus] == "mfa_enrollment_required" {
			a.TOTPSecret, _ = r["secret"].(string)
			_ = s.Creds.Save()
		}
		code, err := TOTP(a.TOTPSecret)
		if err != nil {
			return nil, err
		}
		r, err = c.Post(ctx, "/admin/auth/mfa", M{kCode: code})
		if err != nil {
			return nil, err
		}
		c.CSRF, _ = r["csrf_token"].(string)
		if c.CSRF == "" {
			c.CSRF = c.cookies["admin_csrf"]
		}
		return c, nil
	}
	c, err := signIn()
	if err != nil {
		return nil, err
	}
	if a.Password == "" {
		np := GenPassword()
		if _, err := c.Post(ctx, "/admin/auth/password", M{"current_password": a.TempPassword, kNewPassword: np}); err != nil {
			return nil, err
		}
		a.Password = np
		_ = s.Creds.Save()
		if c, err = signIn(); err != nil {
			return nil, err
		}
	}
	code, err := TOTP(a.TOTPSecret)
	if err != nil {
		return nil, err
	}
	err = c.Do(ctx, http.MethodPost, "/admin/auth/elevate", M{"minutes": 60, "role": "super_admin",
		modReason: "Seeding the disposable seedfull review stack with synthetic data"}, nil, false, map[string]string{"X-Admin-Step-Up": code})
	if err != nil {
		return nil, err
	}
	return c, nil
}

var (
	reSetPwToken = regexp.MustCompile(`set-password#token=([^&\s]+)`)
	reTempPw     = regexp.MustCompile(`(?m)Email:\s+(\S+)\n(?:.*\n){0,6}?\s+Password:\s+(\S+)`)
	reOrgID      = regexp.MustCompile(`Organization created ===\n\s+ID:\s+(\S+)`)
)

// importBootstrap reads the bootstrap-admin output (SEED_BOOTSTRAP_OUT) once:
// the administrators' temporary passwords and the first owner's set-password link.
func (s *Seeder) importBootstrap(ctx context.Context) error {
	path := os.Getenv("SEED_BOOTSTRAP_OUT")
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path) //nolint:gosec // operator-provided path
	if err != nil {
		return err
	}
	out := string(b)
	for _, m := range reTempPw.FindAllStringSubmatch(out, -1) {
		if s.Creds.Admins[m[1]] == nil {
			s.Creds.Admins[m[1]] = &Cred{TempPassword: m[2]}
		}
	}
	if (s.Creds.Users[ownerEmail] == nil || s.Creds.Users[ownerEmail].Password == "") && reSetPwToken.MatchString(out) {
		tok := reSetPwToken.FindStringSubmatch(out)[1]
		pw := GenPassword()
		if _, err := s.client("bootstrap").Post(ctx, "/auth/reset-password", M{kToken: tok, kNewPassword: pw}); err != nil {
			return err
		}
		s.Creds.Users[ownerEmail] = &Cred{Password: pw, Name: "Seedfull Owner"}
	}
	if m := reOrgID.FindStringSubmatch(out); m != nil {
		s.state[s.O.TenantSlug] = m[1]
	}
	return s.Creds.Save()
}

// EnsureTenants creates the volume and peer tenants through the console API.
func (s *Seeder) EnsureTenants(ctx context.Context) error {
	if err := s.prepare(ctx); err != nil {
		return err
	}
	var adm *Client
	for _, t := range []struct{ slug, name, owner string }{
		{s.O.VolumeSlug, "Seedfull Volume Org", "owner.volume@seedfull.example.com"},
		{s.O.PeerSlug, "Seedfull Peer Org (cross-tenant)", "owner.peer@seedfull.example.com"},
	} {
		if s.state[t.slug] != "" {
			continue
		}
		if adm == nil {
			var err error
			if adm, err = s.adminSession(ctx); err != nil {
				return fmt.Errorf("console sign-in: %w", err)
			}
		}
		var list struct {
			Data []struct{ ID, Slug string } `json:"data"`
		}
		if err := adm.Do(ctx, http.MethodGet, "/admin/tenants?per_page=100&search="+t.slug, nil, &list, false, nil); err != nil {
			return err
		}
		found := ""
		for _, x := range list.Data {
			if x.Slug == t.slug {
				found = x.ID
			}
		}
		if found == "" {
			r, err := adm.Post(ctx, "/admin/tenants", M{kName: t.name, "slug": t.slug, kDescription: "Synthetic tenant for the seedfull review stack",
				"owner_email": t.owner, "owner_name": "Seedfull Owner " + strings.TrimPrefix(t.slug, "seedfull-")})
			if err != nil {
				return err
			}
			found, _ = r["id"].(string)
			if setup, ok := r["owner_setup"].(M); ok {
				if tok, _ := setup["setup_token"].(string); tok != "" {
					pw := GenPassword()
					if _, err := s.client("owner-setup").Post(ctx, "/auth/reset-password", M{kToken: tok, kNewPassword: pw}); err == nil {
						s.Creds.Users[t.owner] = &Cred{Password: pw}
						_ = s.Creds.Save()
					}
				}
			}
		}
		s.state[t.slug] = found
	}
	return nil
}

func (s *Seeder) prepare(ctx context.Context) error {
	if s.Creds != nil {
		return nil
	}
	c, err := LoadCreds(s.O.StateDir)
	if err != nil {
		return err
	}
	s.Creds = c
	if err := s.importBootstrap(ctx); err != nil {
		return fmt.Errorf("bootstrap import: %w", err)
	}
	// the full tenant id
	if s.state[s.O.TenantSlug] == "" {
		_, res, err := s.login(ctx, ownerEmail, "")
		if err != nil {
			return err
		}
		if ts, ok := res[tblTenants].([]any); ok {
			for _, x := range ts {
				if m, ok := x.(M); ok && m["slug"] == s.O.TenantSlug {
					s.state[s.O.TenantSlug], _ = m["id"].(string)
				}
			}
		}
	}
	return nil
}

// Run runs every API step for the full tenant.
func (s *Seeder) Run(ctx context.Context) error {
	if err := s.EnsureTenants(ctx); err != nil {
		return err
	}
	tid := s.state[s.O.TenantSlug]
	if tid == "" {
		return errors.New("full tenant id unknown")
	}
	owner, _, err := s.login(ctx, ownerEmail, tid)
	if err != nil {
		return fmt.Errorf("owner sign-in: %w", err)
	}
	if err := s.stepUp(ctx, owner, ownerEmail); err != nil {
		s.logf("step-up: %v", err)
	}
	s.owner = owner
	only := map[string]bool{}
	for _, n := range strings.Split(s.O.Steps, ",") {
		if n = strings.TrimSpace(n); n != "" {
			only[n] = true
		}
	}
	sort.SliceStable(apiSteps, func(i, j int) bool { return apiSteps[i].Order < apiSteps[j].Order })
	for _, st := range apiSteps {
		if len(only) > 0 && !only[st.Name] {
			continue
		}
		owner.Step = st.Name
		n, err := st.Run(ctx, s)
		if err != nil {
			s.stepKO[st.Name]++
			s.logf("step %-28s error: %v", st.Name, Truncate(err.Error(), 300))
		}
		s.stepOK[st.Name] += n
		s.logf("step %-28s ok=%d", st.Name, n)
	}
	s.logf("api errors logged: %d (%s)", s.Log.N, s.Log.path)
	return nil
}

func readAll(resp *http.Response) ([]byte, error) {
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}

// Step is one API seeding step.
type Step struct {
	Order int // steps run by Order: people 10, assets 20, findings 30-49, other modules 50-89, OpenAPI 90
	Name  string
	Run   func(ctx context.Context, s *Seeder) (int, error)
}

// apiSteps run in order; later steps use what earlier ones created.
var apiSteps []Step
