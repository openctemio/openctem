package auth

// The lockout answer with its end time, for the places where the lock is
// already known to the person asking: a signed-in session (step-up, account
// security dialogs, changing the password) or a sign-in that already passed
// the password (the second-factor step). The password step of a sign-in
// never says "locked": it answers every password of a locked account like a
// wrong one (authenticatePassword), so the answer cannot tell a guesser that
// a guess was right or that the address has an account.

import (
	"time"

	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// AccountLockedError is ErrAccountLocked with the time the lock ends.
type AccountLockedError struct {
	Until time.Time
}

func (e *AccountLockedError) Error() string { return ErrAccountLocked.Error() }

// Is makes errors.Is(err, ErrAccountLocked) true.
func (e *AccountLockedError) Is(target error) bool { return target == ErrAccountLocked }

// accountLocked is the lockout error of an account the caller has already
// authenticated: with the end time when it is known.
func accountLocked(u *userdom.User) error {
	if u == nil || u.LockedUntil() == nil {
		return ErrAccountLocked
	}
	return &AccountLockedError{Until: u.LockedUntil().UTC()}
}
