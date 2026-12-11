package audit

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/user"
)

// userActorEmails names an audit actor from the user table.
type userActorEmails struct{ users user.Repository }

// NewUserActorEmails returns an ActorEmailLookup that reads the sign-in address
// of a user. An unknown id (an admin, a deleted user, a service) returns "":
// the row then keeps the id alone, as before.
func NewUserActorEmails(users user.Repository) ActorEmailLookup {
	return userActorEmails{users: users}
}

func (l userActorEmails) ActorEmail(ctx context.Context, id shared.ID) string {
	u, err := l.users.GetByID(ctx, id)
	if err != nil || u == nil {
		return ""
	}
	return u.Email()
}
