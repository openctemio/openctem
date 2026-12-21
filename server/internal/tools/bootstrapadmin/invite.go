package bootstrapadmin

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/openctemio/openctem/server/internal/adminbootstrap"
	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// hostLinkEnv is what a command that prints a one-time link from the host
// gets: the database, the operator, the main site's origin, the logger and
// the roster notifier (nil without platform e-mail).
type hostLinkEnv struct {
	db        *sql.DB
	actor     adminbootstrap.Actor
	uiBaseURL string
	log       *logger.Logger
	notifier  adminconsole.RosterChangeNotifier
}

// runHostLinkCommand is the shared frame of `invite` and `promote`: flags,
// the terminal check (the link is printed once), the database, the operator
// and the roster notifier. define adds the command's own flags; run does
// the work.
func runHostLinkCommand(name string, args []string, getEnv func(string) string, stdout, stderr io.Writer,
	define func(fs *flag.FlagSet), run func(ctx context.Context, env hostLinkEnv) error) int {
	fs := flag.NewFlagSet("bootstrap-admin "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbURL := fs.String("db", "", "Database URL. Testing only: the password then shows in ps; use DATABASE_URL or DB_* env")
	printSecrets := fs.Bool("print-secrets", false, "Print the link even when stdout is not a terminal")
	define(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "Error: "+format+"\n", a...)
		return 1
	}
	if !*printSecrets && !isTerminal(stdout) {
		return fail("stdout is not a terminal, and this command prints a one-time link. Run it attached to a terminal, or pass -print-secrets. Nothing was changed")
	}
	databaseURL := firstNonEmpty(*dbURL, getEnv("DATABASE_URL"), databaseURLFrom(getEnv))
	if databaseURL == "" {
		return fail("Database URL required: set DATABASE_URL, or DB_HOST/DB_USER/DB_PASSWORD/DB_NAME env vars")
	}
	db, err := sql.Open("postgres", databaseURL)
	if err != nil {
		return fail("Error connecting to database: %v", err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		return fail("Error pinging database: %v", err)
	}
	log := logger.New(logger.Config{Level: toolLogLevel, Format: toolLogFormat, Output: stderr})
	env := hostLinkEnv{
		db:        db,
		actor:     commandActor(getEnv),
		uiBaseURL: firstNonEmpty(getEnv("SMTP_BASE_URL"), getEnv("APP_URL")),
		log:       log,
	}
	if mailer, merr := setupMailer(ctx, db, getEnv, stdout, log); merr == nil && mailer != nil {
		env.notifier = rosterMailer{email: mailer, appName: firstNonEmpty(getEnv("BRAND_NAME"), brand.DefaultName)}
	}
	if err := run(ctx, env); err != nil {
		return fail("%v", err)
	}
	return 0
}

// runInvite is `bootstrap-admin invite`: it adds an administrator by
// invitation from the host, for an install whose console cannot send e-mail
// (a new super admin is refused there while approvals are on). The link is
// printed once, so stdout must be a terminal unless -print-secrets is given.
func runInvite(args []string, getEnv func(string) string, stdout, stderr io.Writer) int {
	var email, name, role *string
	return runHostLinkCommand("invite", args, getEnv, stdout, stderr, func(fs *flag.FlagSet) {
		email = fs.String("email", "", "Email of the new administrator")
		name = fs.String("name", "", "Display name (defaults to the email prefix)")
		role = fs.String("role", "ops_admin", "Role: super_admin, ops_admin, readonly")
	}, func(ctx context.Context, env hostLinkEnv) error {
		o := adminbootstrap.InviteOptions{
			Email: *email, Name: *name, Role: *role,
			Actor: env.actor, UIBaseURL: env.uiBaseURL, Logger: env.log,
		}
		if env.notifier != nil {
			o.Notifier = env.notifier
		}
		return adminbootstrap.Invite(ctx, env.db, o, stdout)
	})
}
