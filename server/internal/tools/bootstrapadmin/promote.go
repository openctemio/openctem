package bootstrapadmin

import (
	"context"
	"flag"
	"io"

	"github.com/openctemio/openctem/server/internal/adminbootstrap"
)

// runPromote is `bootstrap-admin promote`: it promotes an existing account
// from the host, for an install whose console cannot send e-mail (the console
// promotes only by e-mail). The accept link is printed once, so stdout must
// be a terminal unless -print-secrets is given. There is no -break-glass: an
// emergency access account is always a new, dedicated one.
func runPromote(args []string, getEnv func(string) string, stdout, stderr io.Writer) int {
	var email, role, reason *string
	return runHostLinkCommand("promote", args, getEnv, stdout, stderr, func(fs *flag.FlagSet) {
		email = fs.String("email", "", "Email of the existing account")
		role = fs.String("role", "ops_admin", "Role: super_admin, ops_admin, readonly")
		reason = fs.String("reason", "", "Why (required; kept in the admin audit log)")
	}, func(ctx context.Context, env hostLinkEnv) error {
		o := adminbootstrap.PromoteOptions{
			Email: *email, Role: *role, Reason: *reason,
			Actor: env.actor, UIBaseURL: env.uiBaseURL, Logger: env.log,
		}
		if env.notifier != nil {
			o.Notifier = env.notifier
		}
		return adminbootstrap.Promote(ctx, env.db, o, stdout)
	})
}
