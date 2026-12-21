package adminconsole

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/totp"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ---- fakes ------------------------------------------------------------------

// fakePromotions keeps promotions in memory with the repository's rules:
// one pending per account, every read and decision checks status, owner and
// expiry.
type fakePromotions struct {
	mu   sync.Mutex
	rows map[string]*admin.Promotion
	// isPromotedErr makes IsPromoted fail (the fail-closed path).
	isPromotedErr error
}

func newFakePromotions() *fakePromotions {
	return &fakePromotions{rows: map[string]*admin.Promotion{}}
}

func (f *fakePromotions) open(p *admin.Promotion, now time.Time) bool {
	return p.Status == admin.PromotionPending && p.ExpiresAt.After(now)
}

func (f *fakePromotions) Create(_ context.Context, p *admin.Promotion) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.rows {
		if r.UserID == p.UserID && r.Status == admin.PromotionPending {
			return admin.ErrPromotionPending
		}
	}
	c := *p
	f.rows[p.ID.String()] = &c
	return nil
}

func (f *fakePromotions) GetPendingForUser(_ context.Context, userID shared.ID, now time.Time) (*admin.Promotion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.rows {
		if r.UserID == userID && f.open(r, now) {
			c := *r
			return &c, nil
		}
	}
	return nil, admin.ErrPromotionNotFound
}

func (f *fakePromotions) PendingExpiryForUser(ctx context.Context, userID shared.ID, now time.Time) (*time.Time, error) {
	p, err := f.GetPendingForUser(ctx, userID, now)
	if errors.Is(err, admin.ErrPromotionNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p.ExpiresAt, nil
}

func (f *fakePromotions) GetPendingByToken(_ context.Context, hash string, userID shared.ID, now time.Time) (*admin.Promotion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.rows {
		if r.TokenHash == hash && r.UserID == userID && f.open(r, now) {
			c := *r
			return &c, nil
		}
	}
	return nil, admin.ErrPromotionNotFound
}

func (f *fakePromotions) ListPending(_ context.Context, now time.Time) ([]*admin.Promotion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []*admin.Promotion{}
	for _, r := range f.rows {
		if f.open(r, now) {
			c := *r
			out = append(out, &c)
		}
	}
	return out, nil
}

func (f *fakePromotions) Decide(_ context.Context, id shared.ID, st admin.PromotionStatus, now time.Time) (*admin.Promotion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rows[id.String()]
	if !ok || !f.open(r, now) {
		return nil, admin.ErrPromotionNotFound
	}
	r.Status, r.DecidedAt = st, &now
	c := *r
	return &c, nil
}

func (f *fakePromotions) DecideByToken(_ context.Context, hash string, userID shared.ID, st admin.PromotionStatus, now time.Time) (*admin.Promotion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.rows {
		if r.TokenHash == hash && r.UserID == userID && f.open(r, now) {
			r.Status, r.DecidedAt = st, &now
			c := *r
			return &c, nil
		}
	}
	return nil, admin.ErrPromotionNotFound
}

func (f *fakePromotions) ExpireDue(_ context.Context, now time.Time) ([]*admin.Promotion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []*admin.Promotion{}
	for _, r := range f.rows {
		if r.Status == admin.PromotionPending && !r.ExpiresAt.After(now) {
			r.Status, r.DecidedAt = admin.PromotionExpired, &now
			c := *r
			out = append(out, &c)
		}
	}
	return out, nil
}

func (f *fakePromotions) ListAcceptedUnlinked(_ context.Context, userID *shared.ID) ([]*admin.Promotion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []*admin.Promotion{}
	for _, r := range f.rows {
		if r.Status == admin.PromotionAccepted && r.LinkedAt == nil && (userID == nil || r.UserID == *userID) {
			c := *r
			out = append(out, &c)
		}
	}
	return out, nil
}

func (f *fakePromotions) ClaimLink(_ context.Context, id shared.ID, now time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rows[id.String()]
	if !ok || r.Status != admin.PromotionAccepted || r.LinkedAt != nil {
		return false, nil
	}
	r.LinkedAt = &now
	return true, nil
}

func (f *fakePromotions) ReleaseLink(_ context.Context, id shared.ID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r, ok := f.rows[id.String()]; ok && r.AdminID == nil {
		r.LinkedAt = nil
	}
	return nil
}

func (f *fakePromotions) SetAdmin(_ context.Context, id, adminID shared.ID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rows[id.String()]
	if !ok {
		return admin.ErrPromotionNotFound
	}
	r.AdminID = &adminID
	return nil
}

func (f *fakePromotions) IsPromoted(_ context.Context, adminID shared.ID) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.isPromotedErr != nil {
		return false, f.isPromotedErr
	}
	for _, r := range f.rows {
		if r.Status == admin.PromotionAccepted && r.AdminID != nil && *r.AdminID == adminID {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakePromotions) only(t *testing.T) *admin.Promotion {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.rows) != 1 {
		t.Fatalf("want one promotion, got %d", len(f.rows))
	}
	for _, r := range f.rows {
		return r
	}
	return nil
}

// fakePromoAccounts is the account side: accounts by email, and the code each
// account's own authenticator shows (used once).
type fakePromoAccounts struct {
	mu       sync.Mutex
	byEmail  map[string]*PromotionAccount
	codes    map[string]string // user id -> the valid code
	used     map[string]bool
	failures int
	locked   bool
}

func (f *fakePromoAccounts) PromotionAccountByEmail(_ context.Context, email string) (*PromotionAccount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a, ok := f.byEmail[strings.ToLower(email)]; ok {
		c := *a
		return &c, nil
	}
	return nil, admin.ErrPromotionNoAccount
}

func (f *fakePromoAccounts) PromotionAccountByID(_ context.Context, id shared.ID) (*PromotionAccount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.byEmail {
		if a.UserID == id {
			c := *a
			return &c, nil
		}
	}
	return nil, admin.ErrPromotionNoAccount
}

func (f *fakePromoAccounts) VerifyAccountCode(_ context.Context, id shared.ID, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.locked {
		return admin.ErrAccountLocked
	}
	want, ok := f.codes[id.String()]
	if !ok {
		return admin.ErrPromotionNeedsTwoStep
	}
	key := id.String() + "/" + code
	if code != want || f.used[key] {
		f.failures++
		return admin.ErrInvalidMFACode
	}
	f.used[key] = true
	return nil
}

type sentPromotion struct {
	to, requestedBy, token string
	role                   admin.AdminRole
}

type fakePromoMailer struct {
	can     bool
	sendErr error
	sent    []sentPromotion
}

func (f *fakePromoMailer) CanDeliver(context.Context) bool { return f.can }
func (f *fakePromoMailer) PromotionURL(token string) string {
	return "https://app.example.test/admin-promotion#token=" + token
}

func (f *fakePromoMailer) SendAdminPromotion(_ context.Context, email, _, requestedBy string, role admin.AdminRole, token string, _ time.Duration) error {
	if f.sendErr != nil {
		return f.sendErr
	}
	f.sent = append(f.sent, sentPromotion{to: email, requestedBy: requestedBy, token: token, role: role})
	return nil
}

// ---- harness ----------------------------------------------------------------

type promoHarness struct {
	*bgHarness
	promos   *fakePromotions
	accts    *fakePromoAccounts
	mailer   *fakePromoMailer
	notices  *fakeRosterNotifier
	target   *PromotionAccount
	acctCode string
}

const promoEmail = "dana@example.com"

func newPromoHarness(t *testing.T) *promoHarness {
	t.Helper()
	b := newBGHarness(t)
	target := &PromotionAccount{
		UserID: shared.NewID(), Email: promoEmail, Name: "Dana",
		CanSignIn: true, EmailVerified: true, TwoStepOn: true,
	}
	h := &promoHarness{
		bgHarness: b,
		promos:    newFakePromotions(),
		accts: &fakePromoAccounts{
			byEmail: map[string]*PromotionAccount{promoEmail: target},
			codes:   map[string]string{target.UserID.String(): "246810"},
			used:    map[string]bool{},
		},
		mailer:   &fakePromoMailer{can: true},
		notices:  &fakeRosterNotifier{},
		target:   target,
		acctCode: "246810",
	}
	b.svc.SetPromotions(h.promos, h.accts, h.mailer)
	b.svc.SetRosterChangeNotifier(h.notices)
	// The account signs in on the console with its own password.
	b.accounts.mu.Lock()
	b.accounts.sessions["refresh-"+promoEmail] = &SignedInUser{UserID: target.UserID, Email: promoEmail, Active: true}
	b.accounts.passwords[target.UserID.String()] = password
	b.accounts.mu.Unlock()
	return h
}

func (h *promoHarness) request(t *testing.T, role admin.AdminRole) string {
	t.Helper()
	if _, err := h.svc.RequestPromotion(context.Background(), h.admin, PromotionInput{
		Email: promoEmail, Role: role, Reason: "on-call rota",
	}, client); err != nil {
		t.Fatalf("request: %v", err)
	}
	if len(h.mailer.sent) == 0 {
		t.Fatal("the accept link is e-mailed to the account")
	}
	return h.mailer.sent[len(h.mailer.sent)-1].token
}

func (h *promoHarness) accept(t *testing.T, token string) {
	t.Helper()
	if _, err := h.svc.AcceptPromotion(context.Background(), h.target.UserID, token, h.acctCode, client); err != nil {
		t.Fatalf("accept: %v", err)
	}
}

func (h *promoHarness) noticeOf(kind string) *RosterChange {
	for i := range h.notices.changes {
		if h.notices.changes[i].Kind == kind {
			return &h.notices.changes[i]
		}
	}
	return nil
}

// ---- request ----------------------------------------------------------------

func TestRequestPromotionRefusals(t *testing.T) {
	cases := []struct {
		name  string
		setup func(h *promoHarness)
		in    PromotionInput
		want  error
	}{
		{"no account", nil, PromotionInput{Email: "nobody@example.com", Role: admin.AdminRoleOpsAdmin, Reason: "r"}, admin.ErrPromotionNoAccount},
		{"break-glass", nil, PromotionInput{Email: promoEmail, Role: admin.AdminRoleSuperAdmin, Reason: "r", BreakGlass: true}, admin.ErrPromotionBreakGlass},
		{"no reason", nil, PromotionInput{Email: promoEmail, Role: admin.AdminRoleOpsAdmin, Reason: "  "}, admin.ErrPromotionReasonRequired},
		{"suspended", func(h *promoHarness) { h.target.CanSignIn = false }, PromotionInput{Email: promoEmail, Role: admin.AdminRoleOpsAdmin, Reason: "r"}, admin.ErrPromotionAccountInactive},
		{"email unconfirmed", func(h *promoHarness) { h.target.EmailVerified = false }, PromotionInput{Email: promoEmail, Role: admin.AdminRoleOpsAdmin, Reason: "r"}, admin.ErrPromotionEmailUnverified},
		{"no two-step", func(h *promoHarness) { h.target.TwoStepOn = false }, PromotionInput{Email: promoEmail, Role: admin.AdminRoleOpsAdmin, Reason: "r"}, admin.ErrPromotionNeedsTwoStep},
		{"no platform e-mail", func(h *promoHarness) { h.mailer.can = false }, PromotionInput{Email: promoEmail, Role: admin.AdminRoleOpsAdmin, Reason: "r"}, admin.ErrPromotionNeedsEmail},
		{"already an administrator", func(h *promoHarness) {
			_, _ = h.addAdmin(t, promoEmail, admin.AdminRoleReadonly, false)
		}, PromotionInput{Email: promoEmail, Role: admin.AdminRoleOpsAdmin, Reason: "r"}, admin.ErrAdminAlreadyExists},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newPromoHarness(t)
			if tc.setup != nil {
				tc.setup(h)
			}
			_, err := h.svc.RequestPromotion(context.Background(), h.admin, tc.in, client)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if len(h.promos.rows) != 0 || len(h.mailer.sent) != 0 {
				t.Fatal("a refused request stores and sends nothing")
			}
		})
	}
}

func TestRequestPromotionStoresHashAuditsAndNotifies(t *testing.T) {
	h := newPromoHarness(t)
	other, _ := h.addAdmin(t, "second@example.com", admin.AdminRoleSuperAdmin, false)
	token := h.request(t, admin.AdminRoleOpsAdmin)

	p := h.promos.only(t)
	if p.TokenHash == token || p.TokenHash != hashToken(token) {
		t.Fatal("only the token's hash is stored")
	}
	if p.Status != admin.PromotionPending || !p.ExpiresAt.Equal(h.clock.Add(admin.PromotionTTL)) {
		t.Fatalf("pending for 72 hours: %+v", p)
	}
	if p.RequestedBy == nil || *p.RequestedBy != h.admin.ID() {
		t.Fatal("the requester is recorded")
	}
	if h.mailer.sent[0].to != promoEmail || h.mailer.sent[0].requestedBy != h.admin.Email() {
		t.Fatalf("mailed to the account's own address: %+v", h.mailer.sent[0])
	}
	e := h.entries.find(ActionPromotionRequested)
	if e == nil || e.Severity != admin.SeverityHigh || e.RequestBody["reason"] != "on-call rota" {
		t.Fatalf("high audit row with the reason: %+v", e)
	}
	for k, v := range e.RequestBody {
		if s, ok := v.(string); ok && strings.Contains(s, token) {
			t.Fatalf("the token never reaches the audit row (%s)", k)
		}
	}
	n := h.noticeOf(RosterAdminPromotion)
	if n == nil || !strings.Contains(n.Summary, promoEmail) {
		t.Fatal("the other administrators are told")
	}
	found := false
	for _, r := range n.Recipients {
		found = found || r == other.Email()
	}
	if !found {
		t.Fatalf("every other administrator is a recipient: %v", n.Recipients)
	}

	// A second request while one waits is refused.
	if _, err := h.svc.RequestPromotion(context.Background(), h.admin, PromotionInput{
		Email: promoEmail, Role: admin.AdminRoleOpsAdmin, Reason: "again",
	}, client); !errors.Is(err, admin.ErrPromotionPending) {
		t.Fatalf("second request: %v", err)
	}
}

func TestRequestPromotionEmailFailureCancels(t *testing.T) {
	h := newPromoHarness(t)
	h.mailer.sendErr = errors.New("smtp down")
	_, err := h.svc.RequestPromotion(context.Background(), h.admin, PromotionInput{
		Email: promoEmail, Role: admin.AdminRoleOpsAdmin, Reason: "r",
	}, client)
	if !errors.Is(err, ErrPromotionEmailFailed) {
		t.Fatalf("err = %v", err)
	}
	if p := h.promos.only(t); p.Status != admin.PromotionCanceled {
		t.Fatalf("an undelivered promotion is canceled, got %s", p.Status)
	}
}

// ---- accept -----------------------------------------------------------------

func TestAcceptPromotionNeedsTheAccountsOwnFreshCode(t *testing.T) {
	h := newPromoHarness(t)
	token := h.request(t, admin.AdminRoleOpsAdmin)
	ctx := context.Background()

	if _, err := h.svc.AcceptPromotion(ctx, h.target.UserID, token, "", client); !errors.Is(err, admin.ErrInvalidMFACode) {
		t.Fatalf("no code: %v", err)
	}
	if _, err := h.svc.AcceptPromotion(ctx, h.target.UserID, token, "000000", client); !errors.Is(err, admin.ErrInvalidMFACode) {
		t.Fatalf("wrong code: %v", err)
	}
	if h.accts.failures != 1 {
		t.Fatal("a wrong code counts toward the account lockout")
	}
	if h.promos.only(t).Status != admin.PromotionPending {
		t.Fatal("still waiting after a wrong code")
	}
	h.accept(t, token)
	p := h.promos.only(t)
	if p.Status != admin.PromotionAccepted {
		t.Fatalf("accepted, got %s", p.Status)
	}
	if _, err := h.admins.GetByEmail(ctx, promoEmail); !admin.IsAdminNotFound(err) {
		t.Fatal("the main site never creates the administrator")
	}
	e := h.entries.find(ActionPromotionAccepted)
	if e == nil || e.Severity != admin.SeverityHigh || e.AdminEmail != promoEmail {
		t.Fatalf("high audit row naming the account: %+v", e)
	}
	// The link is single use.
	if _, err := h.svc.AcceptPromotion(ctx, h.target.UserID, token, h.acctCode, client); !errors.Is(err, admin.ErrPromotionNotFound) {
		t.Fatalf("replay: %v", err)
	}
}

func TestAcceptPromotionOtherAccountGetsNotFound(t *testing.T) {
	h := newPromoHarness(t)
	token := h.request(t, admin.AdminRoleOpsAdmin)
	intruder := shared.NewID()
	h.accts.codes[intruder.String()] = "111111"
	if _, err := h.svc.AcceptPromotion(context.Background(), intruder, token, "111111", client); !errors.Is(err, admin.ErrPromotionNotFound) {
		t.Fatalf("another account's session: %v", err)
	}
	if _, err := h.svc.AcceptPromotion(context.Background(), h.target.UserID, "not-the-token", h.acctCode, client); !errors.Is(err, admin.ErrPromotionNotFound) {
		t.Fatalf("wrong token: %v", err)
	}
	if h.promos.only(t).Status != admin.PromotionPending {
		t.Fatal("nothing changed")
	}
}

func TestAcceptPromotionRechecksConditions(t *testing.T) {
	h := newPromoHarness(t)
	token := h.request(t, admin.AdminRoleOpsAdmin)
	h.target.TwoStepOn = false
	if _, err := h.svc.AcceptPromotion(context.Background(), h.target.UserID, token, h.acctCode, client); !errors.Is(err, admin.ErrPromotionNeedsTwoStep) {
		t.Fatalf("two-step turned off since: %v", err)
	}
}

func TestPromotionExpires(t *testing.T) {
	h := newPromoHarness(t)
	token := h.request(t, admin.AdminRoleOpsAdmin)
	h.clock = h.clock.Add(admin.PromotionTTL + time.Minute)
	if _, err := h.svc.AcceptPromotion(context.Background(), h.target.UserID, token, h.acctCode, client); !errors.Is(err, admin.ErrPromotionNotFound) {
		t.Fatalf("expired link: %v", err)
	}
	if h.promos.only(t).Status != admin.PromotionExpired {
		t.Fatal("the sweep marks it expired")
	}
	if e := h.entries.find(ActionPromotionExpired); e == nil || e.Severity != admin.SeverityHigh {
		t.Fatal("expiry is audited at high severity")
	}
}

func TestDeclineAndCancel(t *testing.T) {
	h := newPromoHarness(t)
	ctx := context.Background()
	token := h.request(t, admin.AdminRoleOpsAdmin)
	if err := h.svc.DeclinePromotion(ctx, shared.NewID(), token, client); !errors.Is(err, admin.ErrPromotionNotFound) {
		t.Fatalf("another account cannot decline: %v", err)
	}
	if err := h.svc.DeclinePromotion(ctx, h.target.UserID, token, client); err != nil {
		t.Fatalf("decline: %v", err)
	}
	if h.entries.find(ActionPromotionDeclined) == nil {
		t.Fatal("decline is audited")
	}

	token = h.request(t, admin.AdminRoleReadonly)
	var pending *admin.Promotion
	for _, r := range h.promos.rows {
		if r.Status == admin.PromotionPending {
			pending = r
		}
	}
	if err := h.svc.CancelPromotion(ctx, h.admin, pending.ID, "wrong person", client); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if _, err := h.svc.AcceptPromotion(ctx, h.target.UserID, token, h.acctCode, client); !errors.Is(err, admin.ErrPromotionNotFound) {
		t.Fatalf("a withdrawn link: %v", err)
	}
	if e := h.entries.find(ActionPromotionCanceled); e == nil || e.RequestBody["reason"] != "wrong person" {
		t.Fatal("cancel is audited with the reason")
	}
}

// ---- console linking and sign-in ---------------------------------------------

func TestAcceptedPromotionLinksAtConsoleSignInWithAccountCode(t *testing.T) {
	h := newPromoHarness(t)
	ctx := context.Background()
	h.accept(t, h.request(t, admin.AdminRoleOpsAdmin))

	res, err := h.svc.Start(ctx, "refresh-"+promoEmail, password, client)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	a, err := h.admins.GetByEmail(ctx, promoEmail)
	if err != nil {
		t.Fatalf("the console created the administrator: %v", err)
	}
	if a.Role() != admin.AdminRoleOpsAdmin || a.IsBreakGlass() {
		t.Fatalf("role from the promotion, never break-glass: %s %v", a.Role(), a.IsBreakGlass())
	}
	p := h.promos.only(t)
	if p.AdminID == nil || *p.AdminID != a.ID() || p.LinkedAt == nil {
		t.Fatal("the promotion records its administrator")
	}
	if h.entries.find(ActionPromotionLinked) == nil {
		t.Fatal("linking is audited")
	}
	if res.Status != StatusMFAEnrollment || !res.AccountCodeRequired {
		t.Fatalf("enrolment asks the account code: %+v", res)
	}
	// The fake's LinkUser records the link only in its map; the database
	// returns the administrator with its account, as here.
	uid := h.target.UserID
	linked := admin.Reconstitute(a.ID(), a.Email(), a.Name(), a.Role(), true, &uid, nil, "", 0, nil, nil, "", a.CreatedAt(), nil, a.UpdatedAt())
	h.admins.mu.Lock()
	h.admins.byID[a.ID().String()] = linked
	h.admins.mu.Unlock()

	code, _ := totp.Code(res.Secret, h.clock)
	if _, _, err := h.svc.VerifyMFAWithAccountCode(ctx, res.PendingToken, code, "", client); !errors.Is(err, admin.ErrPromotionAccountCodeRequired) {
		t.Fatalf("console code alone: %v", err)
	}
	if _, _, err := h.svc.VerifyMFAWithAccountCode(ctx, res.PendingToken, code, "999999", client); !errors.Is(err, admin.ErrInvalidMFACode) {
		t.Fatalf("wrong account code: %v", err)
	}
	h.acctCode = "135791"
	h.accts.codes[h.target.UserID.String()] = h.acctCode
	if _, _, err := h.svc.VerifyMFAWithAccountCode(ctx, res.PendingToken, code, h.acctCode, client); err != nil {
		t.Fatalf("both codes: %v", err)
	}
}

func TestRemovedPromotedAdminIsNotRecreated(t *testing.T) {
	h := newPromoHarness(t)
	ctx := context.Background()
	h.accept(t, h.request(t, admin.AdminRoleOpsAdmin))
	if _, err := h.svc.ListPromotions(ctx); err != nil {
		t.Fatalf("list: %v", err)
	}
	a, err := h.admins.GetByEmail(ctx, promoEmail)
	if err != nil {
		t.Fatalf("the administrators page links accepted promotions: %v", err)
	}
	// Demotion: the handler deletes the row (the foreign key clears admin_id).
	_ = h.admins.Delete(ctx, a.ID())
	h.admins.mu.Lock()
	delete(h.admins.userLink, h.target.UserID.String())
	h.admins.mu.Unlock()
	h.promos.only(t).AdminID = nil

	if _, err := h.svc.Start(ctx, "refresh-"+promoEmail, password, client); !errors.Is(err, admin.ErrInvalidCredentials) {
		t.Fatalf("a demoted account is no administrator: %v", err)
	}
	if _, err := h.admins.GetByEmail(ctx, promoEmail); !admin.IsAdminNotFound(err) {
		t.Fatal("the same acceptance never creates it again")
	}
}

func TestLinkWaitsWhileTheAccountCannotSignIn(t *testing.T) {
	h := newPromoHarness(t)
	ctx := context.Background()
	h.accept(t, h.request(t, admin.AdminRoleOpsAdmin))
	h.target.CanSignIn = false
	h.svc.linkAcceptedPromotions(ctx, nil)
	if _, err := h.admins.GetByEmail(ctx, promoEmail); !admin.IsAdminNotFound(err) {
		t.Fatal("a suspended account is not linked")
	}
	if h.promos.only(t).LinkedAt != nil {
		t.Fatal("left for later, not claimed")
	}
}

func TestPromotedLookupFailureCountsAsPromoted(t *testing.T) {
	h := newPromoHarness(t)
	h.promos.isPromotedErr = errors.New("db down")
	if !h.svc.promotedOrUnknown(context.Background(), h.admin) {
		t.Fatal("fail closed: the stricter rule applies")
	}
}

func TestDemotionIsAuditedAndAnnounced(t *testing.T) {
	h := newPromoHarness(t)
	target, _ := h.addAdmin(t, "promoted@example.com", admin.AdminRoleOpsAdmin, false)
	_, _ = h.addAdmin(t, "third@example.com", admin.AdminRoleSuperAdmin, false)
	h.svc.RecordDemotion(context.Background(), h.admin, target, "left the team", client)
	e := h.entries.find(ActionAdminDemoted)
	if e == nil || e.Severity != admin.SeverityHigh || e.RequestBody["organizations_changed"] != false {
		t.Fatalf("high audit row, organizations untouched: %+v", e)
	}
	if n := h.noticeOf(RosterAdminRemoved); n == nil || !strings.Contains(n.Summary, "normal account") {
		t.Fatal("the other administrators are told")
	}
}
