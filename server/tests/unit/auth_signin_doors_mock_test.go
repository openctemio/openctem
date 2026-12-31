package unit

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/user"
)

// The mock counts on the account alone; the counts per place are tested against
// the database. Every try runs its counting step, right or wrong.

func (m *mockAuthUserRepo) SignInStanding(context.Context, shared.ID, []byte) (user.SignInStanding, error) {
	return user.SignInStanding{}, nil
}

func (m *mockAuthUserRepo) TrySignIn(_ context.Context, id shared.ID, t user.DoorTry) (bool, error) {
	u, ok := m.users[id.String()]
	if !ok {
		return false, nil
	}
	m.updateCalls++
	if u.IsLocked() {
		return false, nil
	}
	if !t.Right {
		if m.updateErr != nil {
			return false, m.updateErr
		}
		u.RecordFailedLogin(t.Rule)
	}
	return true, nil
}

func (m *mockAuthUserRepo) SignInLock(_ context.Context, id shared.ID, _ user.Door, _ bool) (*time.Time, error) {
	if u, ok := m.users[id.String()]; ok && u.IsLocked() {
		return u.LockedUntil(), nil
	}
	return nil, nil
}

func (m *mockAuthUserRepo) SignedIn(ctx context.Context, id shared.ID, _ user.Door, _ []byte) error {
	return m.RecordSuccessfulLogin(ctx, id)
}
