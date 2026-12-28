package handler

// Why an address cannot sign in, for a platform administrator
// (docs/specs/refused-sign-ins-stay-visible.md). The account as it is now
// gives the cause; the record of refused tries adds what somebody tried.

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/refusedsignin"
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
	FirstAt time.Time `json:"first_at"`
	LastAt  time.Time `json:"last_at"`
}

// AdminSignInAnswer is why one address cannot sign in.
type AdminSignInAnswer struct {
	// Cause: no_account, blocked, locked, uses_provider, uses_organization,
	// password_not_set, email_not_verified, wrong_password, wrong_code or
	// nothing_found.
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
