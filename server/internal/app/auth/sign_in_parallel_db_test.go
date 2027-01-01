package auth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// Tries made at the same moment on a real database
// (docs/specs/sign-in-with-the-right-password.md).

type heldTry struct{}

// heldUsers reads the account for a marked try, then lets that try go on only
// after release: it read the account before the others were counted.
type heldUsers struct {
	*postgres.UserRepository
	read    chan struct{}
	release chan struct{}
}

func (r *heldUsers) GetByEmailForAuth(ctx context.Context, email string) (*userdom.User, error) {
	u, err := r.UserRepository.GetByEmailForAuth(ctx, email)
	if ctx.Value(heldTry{}) != nil {
		close(r.read)
		<-r.release
	}
	return u, err
}

// parallelWrong sends n wrong passwords at once, split over the two services,
// each from the network ip gives.
func parallelWrong(t *testing.T, one, two *lockoutHarness, u *userdom.User, n int, ip func(int) string) {
	t.Helper()
	start := make(chan struct{})
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := range n {
		h := one
		if i%2 == 1 {
			h = two
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := h.svc.Login(context.Background(), LoginInput{Email: u.Email(), Password: wrongPassword, IPAddress: ip(i), UserAgent: "test"})
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("sign-in: %v, want ErrInvalidCredentials", err)
		}
	}
}

// Two processes on one database. A right password that is counted after the
// limit was reached is refused, although its try began before; and no more than
// the limit is ever counted.
func TestSignInLimit_ParallelTries_DB(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int
		ip    func(int) string
		late  string
	}{
		{"from many networks", 20, func(i int) string { return fmt.Sprintf("10.%d.%d.9", i/250, i%250) }, "192.0.2.200"},
		{"from one network", 5, func(int) string { return "198.51.100.4" }, "198.51.100.4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			one, two := newLockoutHarness(t), newLockoutHarness(t)
			one.db.SetMaxOpenConns(20)
			two.db.SetMaxOpenConns(20)
			u := one.account()
			users := one.svc.userRepo.(*postgres.UserRepository)
			held := &heldUsers{UserRepository: users, read: make(chan struct{}), release: make(chan struct{})}
			one.svc.userRepo = held

			late := make(chan error, 1)
			go func() {
				_, err := one.svc.Login(context.WithValue(context.Background(), heldTry{}, true),
					LoginInput{Email: u.Email(), Password: rightPassword, IPAddress: tc.late, UserAgent: "test"})
				late <- err
			}()
			<-held.read
			parallelWrong(t, one, two, u, 200, tc.ip)
			close(held.release)

			if err := <-late; !errors.Is(err, ErrInvalidCredentials) {
				t.Errorf("right password counted after the limit: %v, want ErrInvalidCredentials", err)
			}
			if counted := one.shared(u).Count; counted != tc.limit {
				t.Errorf("counted %d tries, want %d", counted, tc.limit)
			}
		})
	}
}
