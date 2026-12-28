// Package refusedsignin describes the refused sign-ins the platform console
// can look up by address (docs/specs/refused-sign-ins-stay-visible.md): tries
// for an address that has no password here, refused social sign-ins and
// "forgot password" requests that sent no link.
//
// The address itself is never stored: a record holds a keyed hash of it.
package refusedsignin

import (
	"context"
	"regexp"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"
)

// Reason is why the try was refused.
type Reason string

// Reasons.
const (
	// PasswordNoLocalPassword: a password was typed for an address that has
	// no account with a password here (no account, a provider's account, or
	// one whose password was never set).
	PasswordNoLocalPassword Reason = "password_no_local_password"
	// SocialSignUpClosed: a social sign-in of an address without an account,
	// where this sign-in may not create one.
	SocialSignUpClosed Reason = "social_sign_up_closed"
	// SocialUseOrganization: the address signs in through its organization.
	SocialUseOrganization Reason = "social_use_organization"
	// SocialOtherSignIn: the address's account signs in another way.
	SocialOtherSignIn Reason = "social_other_sign_in"
	// SocialAddressUnproven: the provider does not vouch for the address.
	SocialAddressUnproven Reason = "social_address_unproven"
	// ResetNoAccount, ResetOtherSignIn and ResetDomainLapsed: a "forgot
	// password" request that sent no link.
	ResetNoAccount    Reason = "reset_no_account"
	ResetOtherSignIn  Reason = "reset_other_sign_in"
	ResetDomainLapsed Reason = "reset_domain_lapsed"
)

// NotKept marks a day on which some tries found no room. It is a row without
// an address, never a reason a caller records.
const NotKept Reason = "not_kept"

// Social reports whether r is a refused Google, Microsoft or GitHub sign-in.
func (r Reason) Social() bool {
	switch r {
	case SocialSignUpClosed, SocialUseOrganization, SocialOtherSignIn, SocialAddressUnproven:
		return true
	}
	return false
}

// Valid reports whether a caller may record r.
func (r Reason) Valid() bool {
	switch r {
	case PasswordNoLocalPassword, SocialSignUpClosed, SocialUseOrganization, SocialOtherSignIn,
		SocialAddressUnproven, ResetNoAccount, ResetOtherSignIn, ResetDomainLapsed:
		return true
	}
	return false
}

// Limits.
const (
	// KeptDays is how many UTC days are kept, today included.
	KeptDays = 30
	// NewRowsPerDay bounds the rows a day can add, whatever arrives.
	NewRowsPerDay = 5000
)

// Day returns the UTC day of t.
func Day(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

// OldestDay returns the first day still kept at now.
func OldestDay(now time.Time) time.Time { return Day(now).AddDate(0, 0, -(KeptDays - 1)) }

// Key is the keyed hash of an address.
type Key [32]byte

// Group is the tries of one address for one reason on one day.
type Group struct {
	Key     Key
	Day     time.Time
	Reason  Reason
	Tries   int64
	FirstAt time.Time
	LastAt  time.Time
}

// Refused is what an administrator reads: the tries for one reason over the
// days kept.
type Refused struct {
	Reason  Reason
	Tries   int64
	FirstAt time.Time
	LastAt  time.Time
}

// Store keeps the groups.
type Store interface {
	// Add adds the groups to what is stored, with at most newRowsPerDay new
	// rows a day. notKept are tries per day that were already dropped; they
	// and the tries that find no room are counted on the day's marker.
	Add(ctx context.Context, groups []Group, notKept map[time.Time]int64, newRowsPerDay int) error
	// ForKey returns the tries since a day, latest first, and whether every
	// try since then was kept.
	ForKey(ctx context.Context, key Key, since time.Time) (refused []Refused, complete bool, err error)
	// Purge deletes the days before a day and returns how many rows went.
	Purge(ctx context.Context, before time.Time) (int64, error)
}

// Recorder records a refused try. It never fails, waits or blocks: the caller
// is answering somebody who may be guessing.
type Recorder interface {
	Record(ctx context.Context, address string, reason Reason)
}

// Exactly one address, with a dot in its domain and nothing around it.
var reAddress = regexp.MustCompile(`^[^\s\p{C}@<>()\[\]\\,;:"]{1,64}@(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,62})\.)+[\p{L}\p{N}-]{2,63}$`)

// WholeAddress returns s in the form accounts are compared in, and whether s
// is one whole email address.
func WholeAddress(s string) (string, bool) {
	if len(s) > 1024 { // before any work on it: the text comes from anybody
		return "", false
	}
	s = norm.NFC.String(strings.ToLower(strings.TrimSpace(s)))
	if len(s) > 254 || !reAddress.MatchString(s) {
		return "", false
	}
	return s, true
}
