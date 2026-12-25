package routes

// Settings > AI > Data masking, real data for one connection, through the
// real router and table (docs/specs/ai-masking-per-connection.md).

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/tenantai"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// testAuthority is the certificate of an authority as a JSON string.
func testAuthority(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Root"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	text, err := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func newRealDataRouteHarness(t *testing.T) *authzPolicyHarness {
	t.Helper()
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		repo := postgres.NewTenantAISettingsRepository(db)
		audit := auditapp.NewAuditService(postgres.NewAuditRepository(db), log)
		hs.AISettings = handler.NewAISettingsHandler(tenantai.NewService(repo, crypto.NewNoOpEncryptor(), audit, nil, nil, log), validator.New(), log)
		masking := tenantai.NewMaskingService(repo, nil, nil, nil, nil, audit, log)
		masking.SetConnections(repo, repo)
		hs.AIMasking = handler.NewAIMaskingHandler(masking, validator.New(), log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	return newChangeAuditHarness(t)
}

func TestAIRealDataRoutes_DB(t *testing.T) {
	const (
		path    = "/api/v1/organization/settings/ai/masking"
		real    = path + "/real-data"
		secrets = real + "/secrets"
		url     = "https://1.1.1.1/v1" // a literal, so that no name is resolved
		other   = "https://8.8.8.8/v1"
	)
	h := newRealDataRouteHarness(t)
	org, foreign := h.tenant(), h.tenant()
	for _, id := range []string{org, foreign} {
		h.exec(`INSERT INTO tenant_ai_settings (tenant_id, source, provider, base_url, model, enabled_at, enabled_by)
			VALUES ($1, 'own', 'openai_compatible', $2, 'local', now(), 'admin')`, id, url)
		h.t.Cleanup(func() {
			_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenant_ai_settings WHERE tenant_id = $1`, id)
		})
	}
	admin, foreignAdmin := h.member(org, "admin"), h.member(foreign, "admin")
	writer := h.member(org, "member") // settings:write, but not an administrator
	h.grantCustomRole(&writer, org, "settings:read", "settings:write")
	get := func() string { t.Helper(); return h.expect(admin, http.MethodGet, path, "", http.StatusOK) }
	version := func() string { t.Helper(); return shownVersion(t, get()) }
	confirm := func(address string) string {
		t.Helper()
		return `{"provider":"openai_compatible","base_url":"` + address + `","version":"` + version() + `","under_our_control":true}`
	}
	has := func(when, body string, allowed, secret bool) {
		t.Helper()
		for field, want := range map[string]bool{"real_data": allowed, "real_secrets": secret} {
			if got := strings.Contains(body, `"`+field+`":true`); got != want {
				t.Errorf("%s: %s = %v, want %v in %s", when, field, got, want, body)
			}
		}
	}

	has("never set", get(), false, false)
	if !strings.Contains(get(), `"may_have_real_data":true`) || !strings.Contains(get(), url) {
		t.Fatalf("the connection is not shown: %s", get())
	}

	// Refusals store nothing.
	h.expect(writer, http.MethodPost, real, confirm(url), http.StatusForbidden)
	h.expect(admin, http.MethodPost, secrets, confirm(url), http.StatusConflict)
	h.expect(admin, http.MethodPost, real, confirm(other), http.StatusConflict)
	h.expect(admin, http.MethodPost, real, `{"provider":"openai_compatible","base_url":"`+url+`","version":"`+version()+`"}`, http.StatusBadRequest)
	for name, v := range map[string]string{"no version": "", "another version": `"version":"2020-01-01T00:00:00Z",`} {
		body := `{"provider":"openai_compatible","base_url":"` + url + `",` + v + `"under_our_control":true}`
		for _, route := range []string{real, secrets} {
			if got := h.expect(admin, http.MethodPost, route, body, http.StatusConflict); !strings.Contains(got, "The connection has changed. Look at it again.") {
				t.Errorf("%s: %s", name, got)
			}
		}
	}
	has("after refusals", get(), false, false)

	has("allowed", h.expect(admin, http.MethodPost, real, confirm(url), http.StatusOK), true, false)
	has("secrets", h.expect(admin, http.MethodPost, secrets, confirm(url), http.StatusOK), true, true)
	// The other organization has the same address and gets nothing from it.
	has("another organization", h.expect(foreignAdmin, http.MethodGet, path, "", http.StatusOK), false, false)
	// Editing the classes keeps both.
	h.expect(admin, http.MethodPut, path, `{"off":["ips"],"mask_subdomain_labels":false,"terms":[]}`, http.StatusOK)
	has("after a policy edit", get(), true, true)
	// Turning off: one at a time, then all.
	has("secrets off", h.expect(admin, http.MethodDelete, secrets, "", http.StatusOK), true, false)
	h.expect(admin, http.MethodPost, secrets, confirm(url), http.StatusOK)
	h.expect(writer, http.MethodDelete, real, "", http.StatusForbidden)
	has("off", h.expect(admin, http.MethodDelete, real, "", http.StatusOK), false, false)

	allowed, stopped := h.auditRows(org, "ai_settings.real_data_allowed"), h.auditRows(org, "ai_settings.real_data_stopped")
	secretRows := h.auditRows(org, "ai_settings.real_secrets_allowed")
	if len(allowed) != 1 || len(secretRows) != 2 || len(stopped) != 2 {
		t.Fatalf("audit rows: allowed %d, secrets %d, stopped %d", len(allowed), len(secretRows), len(stopped))
	}
	if allowed[0].severity != "critical" || secretRows[0].severity != "critical" || allowed[0].actor != admin.id {
		t.Fatalf("audit rows: %+v %+v", allowed[0], secretRows[0])
	}

	// Another address ends both, and the old address does not bring them back.
	settings := "/api/v1/organization/settings/ai"
	mover := admin
	move := func(set string) { t.Helper(); h.expect(mover, http.MethodPut, settings, set, http.StatusOK) }
	allowBoth := func() {
		t.Helper()
		h.expect(admin, http.MethodPost, real, confirm(url), http.StatusOK)
		has("both on", h.expect(admin, http.MethodPost, secrets, confirm(url), http.StatusOK), true, true)
	}
	for name, steps := range map[string][2]string{
		"address":   {`{"base_url":"` + other + `"}`, `{"base_url":"` + url + `"}`},
		"source":    {`{"source":"platform"}`, `{"source":"own"}`},
		"provider":  {`{"provider":"claude","api_key":"sk-` + strings.ReplaceAll(uuid.NewString(), "-", "") + `"}`, `{"provider":"openai_compatible","base_url":"` + url + `","api_key":""}`},
		"sign-in":   {`{"sign_in":"api-key"}`, `{"sign_in":""}`},
		"model":     {`{"model":"local-2"}`, `{"model":"local"}`},
		"authority": {`{"ca_pem":` + testAuthority(t) + `}`, `{"ca_pem":""}`},
		"headers":   {`{"headers":{"X-Route":"value-never-shown"}}`, `{"headers":{}}`},
	} {
		allowBoth()
		mover = h.member(org, "admin") // saves of an address are limited for each person
		h.exec(`UPDATE tenant_ai_settings SET model = 'local' WHERE tenant_id = $1`, org)
		seen := version() // what the page of a person shows who confirms later
		if saved := h.expect(mover, http.MethodPut, settings, steps[0], http.StatusOK); !strings.Contains(saved, `"permissions_ended":["real_data"]`) {
			t.Errorf("%s changed: who saves is not told: %s", name, saved)
		}
		has(name+" changed", get(), false, false)
		for _, route := range []string{real, secrets} {
			h.expect(admin, http.MethodPost, route, `{"provider":"openai_compatible","base_url":"`+url+`","version":"`+seen+`","under_our_control":true}`, http.StatusConflict)
		}
		has(name+" changed, then confirmed from the old page", get(), false, false)
		move(steps[1])
		has(name+" changed back", get(), false, false)
	}
	var ended int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'ai_settings.updated'
		AND metadata->>'real_data_ended' = 'true'`, org).Scan(&ended); err != nil {
		t.Fatal(err)
	}
	if ended != 7 {
		t.Errorf("%d changes say that they ended the permission, want 7", ended)
	}
	var shown int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs a WHERE tenant_id = $1 AND a::text LIKE '%value-never-shown%'`,
		org).Scan(&shown); err != nil || shown != 0 {
		t.Errorf("the value of a header is in %d audit rows (%v)", shown, err)
	}
	// Speed, time and the key do not end it.
	allowBoth()
	key := "sk-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	move(`{"calls_per_minute":30,"answer_seconds":300,"api_key":"` + key + `"}`)
	has("speed, time and key changed", get(), true, true)
	// A permission from before models counted stays until the model changes.
	h.exec(`UPDATE tenant_ai_settings SET masking = masking #- '{connections,own,model}' WHERE tenant_id = $1`, org)
	has("from before", get(), true, true)
	h.expect(admin, http.MethodPost, real, `{"provider":"openai_compatible","base_url":"`+url+`","model":"local-2","version":"`+version()+`","under_our_control":true}`, http.StatusConflict)

	// The key was entered for this address. Another one needs it again, and
	// nothing is stored without it.
	for _, set := range []string{`{"base_url":"` + other + `"}`, `{"provider":"anthropic_compatible"}`, `{"sign_in":"x-api-key"}`} {
		if body := h.expect(admin, http.MethodPut, settings, set, http.StatusBadRequest); !strings.Contains(body, "enter the key again") || strings.Contains(body, key) {
			t.Errorf("%s: %s", set, body)
		}
	}
	var kept bool
	if err := h.db.QueryRowContext(context.Background(), `SELECT base_url = $2 AND provider = 'openai_compatible' AND sign_in = '' AND key_enc IS NOT NULL
		FROM tenant_ai_settings WHERE tenant_id = $1`, org, url).Scan(&kept); err != nil || !kept {
		t.Fatalf("a refused change was stored: %v %v", kept, err)
	}
	has("after refusals", get(), true, true)
	h.expect(writer, http.MethodPut, settings, `{"sign_in":"none"}`, http.StatusForbidden)
}

// A permission from before models counted names none. It stays when another
// setting is saved; the first saved change of the model ends it for good.
func TestAIRealData_PermissionWithoutAModel_DB(t *testing.T) {
	const (
		settings = "/api/v1/organization/settings/ai"
		url      = "https://1.1.1.1/v1"
		mail     = "ops@example.org"
	)
	h := newRealDataRouteHarness(t)
	org := h.tenant()
	h.t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenant_ai_settings WHERE tenant_id = $1`, org)
	})
	h.exec(`INSERT INTO tenant_ai_settings (tenant_id, source, provider, base_url, model, enabled_at, enabled_by, masking)
		VALUES ($1, 'own', 'openai_compatible', $2, 'local', now(), 'admin',
		        jsonb_build_object('connections', jsonb_build_object('own', jsonb_build_object('provider', 'openai_compatible', 'base_url', $2::text))))`, org, url)
	admin := h.member(org, "admin")
	repo := postgres.NewTenantAISettingsRepository(&postgres.DB{DB: h.db})
	// sent is the text the model would get with the settings and the policy as stored now.
	sent := func() string {
		t.Helper()
		ctx, id := context.Background(), shared.MustIDFromString(org)
		set, err := repo.Get(ctx, id, tenant.AISettings{})
		if err != nil {
			t.Fatal(err)
		}
		p, err := repo.GetMasking(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		m, err := aimask.New(make([]byte, aimask.KeySize), p.MaskerPolicyFor(set.Connection()))
		if err != nil {
			t.Fatal(err)
		}
		return m.MaskText("owner " + mail)
	}
	for _, c := range []struct {
		save string
		real bool
	}{
		{`{"max_parallel":4}`, true},
		{`{"calls_per_minute":30,"answer_seconds":300}`, true},
		{`{"model":"local"}`, true}, // the same model is no change
		{`{"model":"local-2"}`, false},
		{`{"model":"local"}`, false}, // the first model does not bring it back
	} {
		if c.real && !strings.Contains(sent(), mail) {
			t.Fatalf("before %s: the stored permission does not count: %q", c.save, sent())
		}
		h.expect(admin, http.MethodPut, settings, c.save, http.StatusOK)
		if got := sent(); strings.Contains(got, mail) != c.real {
			t.Errorf("after %s the model gets %q, real data: want %v", c.save, got, c.real)
		}
		var stored bool
		if err := h.db.QueryRowContext(context.Background(), `SELECT masking ? 'connections' FROM tenant_ai_settings WHERE tenant_id = $1`, org).Scan(&stored); err != nil || stored != c.real {
			t.Errorf("after %s the permission is stored: %v, want %v (%v)", c.save, stored, c.real, err)
		}
	}
}

// shownVersion is the version of the connection in an answer of the masking routes.
func shownVersion(t *testing.T, body string) string {
	t.Helper()
	var got handler.AIMaskingResponse
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	return got.Connection.Version
}

// readThen runs a step right after the next read of the policy: another
// administrator between a read and the write that follows it.
type readThen struct {
	*postgres.TenantAISettingsRepository
	step func()
}

func (r *readThen) GetMasking(ctx context.Context, id shared.ID) (tenant.AIMaskingPolicy, error) {
	p, err := r.TenantAISettingsRepository.GetMasking(ctx, id)
	if step := r.step; step != nil {
		r.step = nil
		step()
	}
	return p, err
}

// R8: a choice turned off stays off, whatever another administrator was
// changing at that moment.
func TestAIRealData_TurningOffWins_DB(t *testing.T) {
	const url = "https://1.1.1.1/v1"
	h := newAuthzPolicyHarness(t)
	org := h.tenant()
	h.t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenant_ai_settings WHERE tenant_id = $1`, org)
	})
	h.exec(`INSERT INTO tenant_ai_settings (tenant_id, source, provider, base_url, model, enabled_at, enabled_by)
		VALUES ($1, 'own', 'openai_compatible', $2, 'local', now(), 'admin')`, org, url)
	ctx, actx := context.Background(), auditapp.AuditContext{ActorID: uuid.NewString()}
	in := tenantai.RealDataInput{Provider: "openai_compatible", BaseURL: url, UnderOurControl: true}
	repo := postgres.NewTenantAISettingsRepository(&postgres.DB{DB: h.db})
	service := func(r tenant.AIMaskingRepository) *tenantai.MaskingService {
		s := tenantai.NewMaskingService(r, nil, nil, nil, nil, nil, logger.NewNop())
		s.SetConnections(repo, repo)
		return s
	}
	first := service(repo)
	in.Version = versionNow(t, first, org)
	stop := func(secretsOnly bool) {
		if _, err := first.StopRealData(ctx, org, secretsOnly, actx); err != nil {
			t.Error(err)
		}
	}
	for name, c := range map[string]struct {
		secrets  bool // on before
		between  func()
		then     func(*tenantai.MaskingService) (tenantai.MaskingView, error)
		conflict bool
		want     tenant.AIRealData
	}{
		"secrets on, all stopped": {false, func() { stop(false) }, func(s *tenantai.MaskingService) (tenantai.MaskingView, error) {
			return s.AllowRealSecrets(ctx, org, in, actx)
		}, true, tenant.AIRealData{}},
		"secrets off, all stopped": {true, func() { stop(false) }, func(s *tenantai.MaskingService) (tenantai.MaskingView, error) {
			return s.StopRealData(ctx, org, true, actx)
		}, false, tenant.AIRealData{}},
		"real data confirmed again, secrets stopped": {true, func() { stop(true) }, func(s *tenantai.MaskingService) (tenantai.MaskingView, error) {
			return s.AllowRealData(ctx, org, in, actx)
		}, false, tenant.AIRealData{Allowed: true}},
		"real data confirmed again, all stopped": {true, func() { stop(false) }, func(s *tenantai.MaskingService) (tenantai.MaskingView, error) {
			return s.AllowRealData(ctx, org, in, actx)
		}, false, tenant.AIRealData{Allowed: true}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := first.AllowRealData(ctx, org, in, actx); err != nil {
				t.Fatal(err)
			}
			if c.secrets {
				if _, err := first.AllowRealSecrets(ctx, org, in, actx); err != nil {
					t.Fatal(err)
				}
			}
			v, err := c.then(service(&readThen{repo, c.between}))
			if c.conflict != errors.Is(err, shared.ErrConflict) || !c.conflict && err != nil {
				t.Errorf("error = %v, want a conflict: %v", err, c.conflict)
			}
			p, err := repo.GetMasking(ctx, shared.MustIDFromString(org))
			if err != nil {
				t.Fatal(err)
			}
			conn := tenant.AIConnection{ID: tenant.AIConnectionOwn, Provider: tenant.LLMProviderOpenAICompatible, BaseURL: url, Model: "local"}
			if got := p.RealData(conn); got != c.want {
				t.Errorf("stored %+v, want %+v", got, c.want)
			}
			if !c.conflict && v.Connection.AIRealData != c.want {
				t.Errorf("answered %+v, want %+v", v.Connection.AIRealData, c.want)
			}
		})
	}
}

func versionNow(t *testing.T, s *tenantai.MaskingService, org string) string {
	t.Helper()
	v, err := s.GetMasking(context.Background(), org)
	if err != nil {
		t.Fatal(err)
	}
	return v.Connection.Version
}

// R8: a permission is for the connection the server read when the person
// confirmed. One that another administrator changes before the write gets none,
// whatever part of it changed.
func TestAIRealData_ConnectionChangedBeforeTheWrite_DB(t *testing.T) {
	const url = "https://1.1.1.1/v1"
	h := newAuthzPolicyHarness(t)
	org := h.tenant()
	id := shared.MustIDFromString(org)
	h.t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenant_ai_settings WHERE tenant_id = $1`, org)
	})
	ctx, actx := context.Background(), auditapp.AuditContext{ActorID: uuid.NewString()}
	in := tenantai.RealDataInput{Provider: "openai_compatible", BaseURL: url, UnderOurControl: true}
	repo := postgres.NewTenantAISettingsRepository(&postgres.DB{DB: h.db})
	service := func(r tenant.AIMaskingRepository) *tenantai.MaskingService {
		s := tenantai.NewMaskingService(r, nil, nil, nil, nil, nil, logger.NewNop())
		s.SetConnections(repo, repo)
		return s
	}
	first := service(repo)
	for name, change := range map[string]func(*tenant.AISettings){
		"sign-in":   func(s *tenant.AISettings) { s.SignIn = "api-key" },
		"headers":   func(s *tenant.AISettings) { s.HeadersEnc, s.HeaderNames = "another", []string{"x-route"} },
		"authority": func(s *tenant.AISettings) { s.CAPEM = "another" },
		"model":     func(s *tenant.AISettings) { s.ModelOverride = "local-2" },
	} {
		for _, secrets := range []bool{false, true} {
			t.Run(name+map[bool]string{true: ", secrets"}[secrets], func(t *testing.T) {
				h.exec(`DELETE FROM tenant_ai_settings WHERE tenant_id = $1`, org)
				h.exec(`INSERT INTO tenant_ai_settings (tenant_id, source, provider, base_url, model, enabled_at, enabled_by)
					VALUES ($1, 'own', 'openai_compatible', $2, 'local', now(), 'admin')`, org, url)
				in.Version = versionNow(t, first, org)
				between := func() {
					cur, err := repo.Get(ctx, id, tenant.AISettings{})
					if err != nil {
						t.Fatal(err)
					}
					next := cur
					change(&next)
					if err := repo.Save(ctx, id, next, cur.UpdatedAt); err != nil {
						t.Fatal(err)
					}
				}
				want := tenant.AIRealData{}
				act := (*tenantai.MaskingService).AllowRealData
				if secrets {
					// Real data is on, and is confirmed for the changed connection too.
					want.Allowed, act = true, (*tenantai.MaskingService).AllowRealSecrets
					if _, err := first.AllowRealData(ctx, org, in, actx); err != nil {
						t.Fatal(err)
					}
					changed := between
					between = func() {
						changed()
						now := in
						now.Version = versionNow(t, first, org)
						if _, err := first.AllowRealData(ctx, org, now, actx); err != nil {
							t.Fatal(err)
						}
					}
				}
				if _, err := act(service(&readThen{repo, between}), ctx, org, in, actx); !errors.Is(err, shared.ErrConflict) {
					t.Errorf("error = %v, want a conflict", err)
				}
				p, err := repo.GetMasking(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				set, err := repo.Get(ctx, id, tenant.AISettings{})
				if err != nil {
					t.Fatal(err)
				}
				if got := p.RealData(set.Connection()); got != want {
					t.Errorf("stored %+v, want %+v", got, want)
				}
			})
		}
	}
}
