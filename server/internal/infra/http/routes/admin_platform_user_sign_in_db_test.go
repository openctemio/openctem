package routes

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	refusedapp "github.com/openctemio/openctem/server/internal/app/refusedsignin"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/refusedsignin"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Why an address cannot sign in, as the console reads it
// (docs/specs/refused-sign-ins-stay-visible.md, scenarios 1, 2, 5, 6, 15 and
// 16).

type brokenRecord struct{}

func (brokenRecord) ForAddress(context.Context, string) ([]refusedsignin.Refused, bool, error) {
	return nil, false, errors.New("record away")
}

func newSignInAnswerHarness(t *testing.T, reader func(*refusedapp.Service) handler.RefusedSignInReader) (*chainHarness, *refusedapp.Service) {
	t.Helper()
	var service *refusedapp.Service
	h := newChainHarness(t, func(h *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		log := logger.NewNop()
		service = refusedapp.NewService(postgres.NewRefusedSignInRepository(db), []byte("test-key-"+uuid.NewString()), log)
		h.AdminPlatformUser = handler.NewAdminPlatformUserHandler(postgres.NewPlatformUserDirectory(db), nil, log).
			WithAudit(postgres.NewAuditLogRepository(db)).WithRefusedSignIns(reader(service))
		h.AdminAuditMiddleware = middleware.NewAuditMiddleware(postgres.NewAuditLogRepository(db), log)
	})
	return h, service
}

func theRecord(s *refusedapp.Service) handler.RefusedSignInReader { return s }

func (c *consoleAdmin) signInAnswer(t *testing.T, address string) *handler.AdminSignInAnswer {
	t.Helper()
	code, body := c.do(http.MethodGet, "/api/v1/admin/platform-users?q="+url.QueryEscape(address), nil, false)
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	var list handler.AdminPlatformUserListResponse
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	return list.SignIn
}

func TestAdminSignInAnswer_DB(t *testing.T) {
	h, record := newSignInAnswerHarness(t, theRecord)
	c := h.newAdmin(admin.AdminRoleOpsAdmin)
	c.verify()
	tag := uuid.NewString()[:8]
	ctx := context.Background()
	account := func(name, set string) (address, id string) {
		t.Helper()
		address, id = name+"-"+tag+"@it.test", uuid.NewString()
		h.exec(`INSERT INTO users (id, email, name, email_verified, password_hash) VALUES ($1, $2, 'Person', true, 'x')`, id, address)
		t.Cleanup(func() { h.exec(`DELETE FROM users WHERE id = $1`, id) })
		if set != "" {
			h.exec(`UPDATE users SET `+set+` WHERE id = $1`, id)
		}
		return address, id
	}

	for name, tc := range map[string]struct{ set, cause string }{
		"fine":     {``, "nothing_found"},
		"blocked":  {`status = 'suspended', blocked_at = now(), locked_until = now() + interval '1 hour'`, "blocked"},
		"locked":   {`locked_until = now() + interval '1 hour', failed_login_attempts = 5`, "locked"},
		"unlocked": {`locked_until = now() - interval '1 hour'`, "nothing_found"},
		"inactive": {`status = 'inactive'`, "blocked"},
		"google":   {`auth_provider = 'google', password_hash = NULL`, "uses_provider"},
		"saml":     {`auth_provider = 'saml', password_hash = NULL`, "uses_organization"},
		"managed":  {`password_hash = NULL, sso_signed_in_at = now()`, "uses_organization"},
		"both":     {`sso_signed_in_at = now()`, "nothing_found"},
		"unset":    {`password_hash = NULL, email_verified = false`, "password_not_set"},
		"unproven": {`email_verified = false`, "email_not_verified"},
		"wrong":    {`last_failed_login_at = now(), last_failed_login_reason = 'wrong_password', last_login_at = now() - interval '1 day'`, "wrong_password"},
		"code":     {`last_failed_login_at = now(), last_failed_login_reason = 'wrong_code'`, "wrong_code"},
		"since":    {`last_failed_login_at = now() - interval '1 hour', last_failed_login_reason = 'wrong_password', last_login_at = now()`, "nothing_found"},
	} {
		t.Run(name, func(t *testing.T) {
			address, id := account(name, tc.set)
			a := c.signInAnswer(t, strings.ToUpper(address))
			if a == nil || a.Cause != tc.cause || a.AccountID != id || a.MayBeHidden || !a.RecordsAvailable || a.KeptDays != 30 {
				t.Fatalf("%+v, want %s", a, tc.cause)
			}
			if (tc.cause == "locked") != (a.LockedUntil != nil) {
				t.Fatalf("locked until: %+v", a)
			}
			// The account's page says the same.
			code, body := c.do(http.MethodGet, "/api/v1/admin/platform-users/"+id, nil, false)
			var d handler.AdminPlatformUserDetailResponse
			if err := json.Unmarshal([]byte(body), &d); code != http.StatusOK || err != nil || d.SignIn == nil || d.SignIn.Cause != tc.cause {
				t.Fatalf("account page: %d %v %s", code, err, body)
			}
		})
	}

	t.Run("an address without an account, with its tries", func(t *testing.T) {
		address := "nobody-" + tag + "@it.test"
		for range 3 {
			record.Record(ctx, address, refusedsignin.PasswordNoLocalPassword)
		}
		record.Record(ctx, address, refusedsignin.ResetNoAccount)
		record.Record(ctx, "other-"+tag+"@it.test", refusedsignin.ResetNoAccount)
		record.Flush(ctx)
		a := c.signInAnswer(t, address)
		if a == nil || a.Cause != "no_account" || a.AccountID != "" || len(a.Refused) != 2 {
			t.Fatalf("%+v", a)
		}
		for _, r := range a.Refused {
			if want := map[string]int64{"password_no_local_password": 3, "reset_no_account": 1}[r.Reason]; r.Tries != want || r.LastAt.IsZero() {
				t.Fatalf("%+v", r)
			}
		}
	})

	// The password works, and another way in was refused: that is the answer,
	// until the person signs in or fails in a newer way.
	t.Run("another way in was refused", func(t *testing.T) {
		for name, tc := range map[string]struct {
			set, cause string
			reason     refusedsignin.Reason
		}{
			"never signed in":  {``, "other_sign_in_refused", refusedsignin.SocialOtherSignIn},
			"signed in before": {`last_login_at = now() - interval '1 hour'`, "other_sign_in_refused", refusedsignin.SocialUseOrganization},
			"signed in since":  {`last_login_at = now() + interval '1 hour'`, "nothing_found", refusedsignin.SocialOtherSignIn},
			"failed before":    {`last_failed_login_at = now() - interval '1 hour', last_failed_login_reason = 'wrong_password'`, "other_sign_in_refused", refusedsignin.SocialOtherSignIn},
			"failed since":     {`last_failed_login_at = now() + interval '1 hour', last_failed_login_reason = 'wrong_password'`, "wrong_password", refusedsignin.SocialOtherSignIn},
			"locked":           {`locked_until = now() + interval '1 hour'`, "locked", refusedsignin.SocialOtherSignIn},
			"not a way in":     {``, "nothing_found", refusedsignin.ResetDomainLapsed},
		} {
			address, _ := account("other-"+strings.ReplaceAll(name, " ", "-"), tc.set)
			record.Record(ctx, address, tc.reason)
			record.Flush(ctx)
			if a := c.signInAnswer(t, address); a == nil || a.Cause != tc.cause || len(a.Refused) != 1 {
				t.Errorf("%s: %+v, want %s", name, a, tc.cause)
			}
		}
	})

	t.Run("part of an address gets no answer", func(t *testing.T) {
		for _, q := range []string{"nobody-" + tag, "@it.test", tag} {
			if a := c.signInAnswer(t, q); a != nil {
				t.Fatalf("%q: %+v", q, a)
			}
		}
	})

	t.Run("a read-only administrator", func(t *testing.T) {
		r := h.newAdmin(admin.AdminRoleReadonly)
		r.verify()
		if code, body := r.do(http.MethodGet, "/api/v1/admin/platform-users?q="+url.QueryEscape("nobody-"+tag+"@it.test"), nil, false); code != http.StatusForbidden || strings.Contains(body, "sign_in") {
			t.Fatalf("%d %s", code, body)
		}
	})
}

// Scenario 15: an operations administrator cannot tell a console
// administrator's address from one without an account; the owner can.
func TestAdminSignInAnswer_ConsoleAdministratorStaysHidden_DB(t *testing.T) {
	h, record := newSignInAnswerHarness(t, theRecord)
	owner := h.newAdmin(admin.AdminRoleSuperAdmin)
	owner.verify()
	ops := h.newAdmin(admin.AdminRoleOpsAdmin)
	ops.verify()
	address := owner.a.Email()
	record.Record(context.Background(), address, refusedsignin.PasswordNoLocalPassword)
	record.Flush(context.Background())

	hidden, none := ops.signInAnswer(t, address), ops.signInAnswer(t, "nobody-"+uuid.NewString()+"@it.test")
	x, _ := json.Marshal(hidden)
	y, _ := json.Marshal(none)
	if hidden == nil || string(x) != string(y) || !hidden.MayBeHidden || hidden.Cause != "no_account" {
		t.Fatalf("the two answers differ:\n%s\n%s", x, y)
	}
	seen := owner.signInAnswer(t, address)
	if seen == nil || seen.Cause != "password_not_set" || seen.AccountID == "" || len(seen.Refused) != 1 {
		t.Fatalf("the owner sees %+v", seen)
	}
	if a := owner.signInAnswer(t, "nobody-"+uuid.NewString()+"@it.test"); a == nil || a.MayBeHidden {
		t.Fatalf("nothing is hidden from the owner: %+v", a)
	}
}

// The cause does not need the record.
func TestAdminSignInAnswer_RecordAway_DB(t *testing.T) {
	h, _ := newSignInAnswerHarness(t, func(*refusedapp.Service) handler.RefusedSignInReader { return brokenRecord{} })
	c := h.newAdmin(admin.AdminRoleOpsAdmin)
	c.verify()
	a := c.signInAnswer(t, "nobody-"+uuid.NewString()+"@it.test")
	if a == nil || a.Cause != "no_account" || a.RecordsAvailable || a.RecordsComplete || a.Refused == nil {
		t.Fatalf("%+v", a)
	}
}
