package handler

// Why an address cannot sign in, for a platform administrator
// (docs/specs/refused-sign-ins-stay-visible.md). The account as it is now
// gives the cause; the record of refused tries adds what somebody tried.

import (
	"context"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/refusedsignin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Causes, in the order they are looked for.
const (
	signInNoAccount      = "no_account"
	signInBlocked        = "blocked"
	signInLocked         = "locked"
	signInProvider       = "uses_provider"
	signInOrganization   = "uses_organization"
	signInPasswordNotSet = "password_not_set"
	signInNotVerified    = "email_not_verified"
	signInOtherRefused   = "other_sign_in_refused"
	signInWrongPassword  = "wrong_password"
	signInWrongCode      = "wrong_code"
	signInNothingFound   = "nothing_found"
)

// RefusedSignInReader reads the record of refused sign-ins of an address.
type RefusedSignInReader interface {
	ForAddress(ctx context.Context, address string) (refused []refusedsignin.Refused, complete bool, err error)
}

// WithRefusedSignIns wires the record of refused sign-ins.
func (h *AdminPlatformUserHandler) WithRefusedSignIns(r RefusedSignInReader) *AdminPlatformUserHandler {
	h.refused = r
	return h
}

// AdminSignInRefused is the refused tries of an address for one reason.
type AdminSignInRefused struct {
	// Reason: password_no_local_password, social_sign_up_closed,
	// social_use_organization, social_other_sign_in, social_address_unproven,
	// reset_no_account, reset_other_sign_in or reset_domain_lapsed.
	Reason  string    `json:"reason"`
	Tries   int64     `json:"tries"`
	FirstAt time.Time `json:"first_at,omitzero"`
	LastAt  time.Time `json:"last_at,omitzero"`
}

// AdminSignInAnswer is why one address cannot sign in.
type AdminSignInAnswer struct {
	// Cause: no_account, blocked, locked, uses_provider, uses_organization,
	// password_not_set, email_not_verified, other_sign_in_refused,
	// wrong_password, wrong_code or nothing_found.
	Cause string `json:"cause"`
	// MayBeHidden: there may be an account this administrator may not see (a
	// console administrator's). Set for every no_account answer to somebody
	// who may not see those, so it says nothing about this address.
	MayBeHidden   bool       `json:"may_be_hidden"`
	AccountID     string     `json:"account_id,omitempty"`
	AuthProvider  string     `json:"auth_provider,omitempty"`
	LockedUntil   *time.Time `json:"locked_until,omitempty"`
	LastFailureAt *time.Time `json:"last_failure_at,omitempty"`
	// EmailDelivery: the server can send email. False: "forgot password"
	// sends nothing to anybody.
	EmailDelivery bool `json:"email_delivery"`
	// Refused are the tries that left nothing on the account, latest first.
	Refused []AdminSignInRefused `json:"refused"`
	// RecordsAvailable: the record could be read. RecordsComplete: no try of
	// the days kept was left out for lack of room.
	RecordsAvailable bool `json:"records_available"`
	RecordsComplete  bool `json:"records_complete"`
	// KeptDays is how far back the record goes.
	KeptDays int `json:"kept_days"`
}

// signInByAddress answers for a searched address. A console administrator's
// account answers like no account to somebody who may not see those, and its
// tries are left out: they would tell the two apart.
func (h *AdminPlatformUserHandler) signInByAddress(r *http.Request, address string, now time.Time) (*AdminSignInAnswer, error) {
	account, err := h.dir.ByAddress(r.Context(), address)
	if err != nil && !shared.IsNotFound(err) { //errmap:ok not found means "no account with this address", which is the answer
		return nil, err
	}
	if err != nil || account.Erased {
		account = nil
	}
	seesAll := adminIsSuper(r)
	hidden := account != nil && account.IsPlatformAdmin && !seesAll
	if hidden {
		account = nil
	}
	a := h.signInAnswer(r.Context(), address, account, now)
	a.MayBeHidden = account == nil && !seesAll
	if hidden {
		a.Refused = []AdminSignInRefused{}
	}
	return a, nil
}

// signInAnswer is why an address cannot sign in; account is nil when it has
// none. A record that cannot be read costs the tries, never the cause.
func (h *AdminPlatformUserHandler) signInAnswer(ctx context.Context, address string, account *postgres.PlatformUserSummary, now time.Time) *AdminSignInAnswer {
	a := &AdminSignInAnswer{
		Cause: signInCause(account, now), EmailDelivery: h.emailDelivery != nil && h.emailDelivery(),
		Refused: []AdminSignInRefused{}, KeptDays: refusedsignin.KeptDays,
	}
	if account != nil {
		a.AccountID, a.AuthProvider, a.LastFailureAt = account.ID, account.AuthProvider, account.LastFailedLoginAt
		if a.Cause == signInLocked {
			a.LockedUntil = account.LockedUntil
		}
	}
	if h.refused == nil {
		return a
	}
	refused, complete, err := h.refused.ForAddress(ctx, address)
	if err != nil {
		h.logger.Error("read the record of refused sign-ins", "error", logger.SanitizeError(err))
		return a
	}
	a.RecordsAvailable, a.RecordsComplete = true, complete
	for _, f := range refused {
		a.Refused = append(a.Refused, AdminSignInRefused{Reason: string(f.Reason), Tries: f.Tries, FirstAt: f.FirstAt, LastAt: f.LastAt})
	}
	if account != nil && otherSignInRefused(a.Cause, account, refused) {
		a.Cause = signInOtherRefused
	}
	return a
}

// otherSignInRefused reports whether an account that its password opens was
// last refused another way in (Google, Microsoft, GitHub): after its last
// sign-in, and after its last wrong password or code.
func otherSignInRefused(cause string, u *postgres.PlatformUserSummary, refused []refusedsignin.Refused) bool {
	switch cause {
	case signInNothingFound, signInWrongPassword, signInWrongCode:
	default:
		return false
	}
	for _, f := range refused {
		if f.Reason.Social() && (u.LastLoginAt == nil || f.LastAt.After(*u.LastLoginAt)) &&
			(u.LastFailedLoginAt == nil || f.LastAt.After(*u.LastFailedLoginAt)) {
			return true
		}
	}
	return false
}

// signInCause is the first cause that fits the account as it is now.
func signInCause(u *postgres.PlatformUserSummary, now time.Time) string {
	if u == nil {
		return signInNoAccount
	}
	provider := user.AuthProvider(u.AuthProvider)
	switch {
	case u.Status != string(user.StatusActive):
		return signInBlocked
	case u.LockedUntil != nil && u.LockedUntil.After(now):
		return signInLocked
	case provider == user.AuthProviderGoogle, provider == user.AuthProviderGitHub, provider == user.AuthProviderMicrosoft:
		return signInProvider
	case provider != user.AuthProviderLocal:
		return signInOrganization
	case !u.HasPassword && u.UsesOrganization:
		return signInOrganization
	case !u.HasPassword:
		return signInPasswordNotSet
	case !u.EmailVerified:
		return signInNotVerified
	}
	if u.LastFailedLoginAt != nil && (u.LastLoginAt == nil || u.LastFailedLoginAt.After(*u.LastLoginAt)) {
		switch u.LastFailedLoginReason {
		case user.FailedLoginWrongPassword:
			return signInWrongPassword
		case user.FailedLoginWrongCode:
			return signInWrongCode
		}
	}
	return signInNothingFound
}
