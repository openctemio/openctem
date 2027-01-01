package adminbootstrap

// `bootstrap-admin promote`: the host path for promoting an existing account
// to platform administrator (docs/architecture/admin-promotion.md), for a
// console that cannot send e-mail. It checks the same conditions as the
// console (the account can sign in, its address is confirmed, two-step
// sign-in is on, it is not an administrator and has no waiting promotion),
// stores the waiting promotion, prints the accept link once on the host
// terminal, audits it and tells every administrator. The person still
// accepts on the main site with their own sign-in and a fresh two-step code;
// the console creates the administrator at their first console sign-in. An
// emergency access account is never a promoted one: there is no -break-glass.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/password"
)

// AuditActionPromotionRequested is the console's action, so the audit log
// reads the same whichever path asked.
const AuditActionPromotionRequested = adminconsole.ActionPromotionRequested

// PromoteOptions describes the promotion.
type PromoteOptions struct {
	Email  string
	Role   string
	Reason string
	Actor  Actor
	// UIBaseURL is the main site's origin for the printed accept link.
	UIBaseURL string
	Notifier  adminconsole.RosterChangeNotifier
	Logger    *logger.Logger
}

// Promote stores a waiting promotion and prints its accept link once.
func Promote(ctx context.Context, db *sql.DB, o PromoteOptions, out io.Writer) error {
	o.Email = strings.ToLower(strings.TrimSpace(o.Email))
	if o.Email == "" || !strings.Contains(o.Email, "@") {
		return errors.New("a valid -email is required")
	}
	if o.Role == "" {
		o.Role = string(admin.AdminRoleOpsAdmin)
	}
	if !admin.AdminRole(o.Role).IsValid() {
		return errors.New("invalid role. Must be one of: super_admin, ops_admin, readonly")
	}
	o.Reason = strings.TrimSpace(o.Reason)
	if o.Reason == "" {
		return errors.New("a -reason is required")
	}
	if err := CheckSchema(ctx, db); err != nil {
		return err
	}

	token, err := password.GenerateResetToken()
	if err != nil {
		return fmt.Errorf("generating the link: %w", err)
	}
	now := time.Now()
	expires := now.Add(admin.PromotionTTL)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		userID                    string
		active, verified, twoStep bool
		isAdmin, pending          bool
	)
	err = tx.QueryRowContext(ctx, `
		SELECT u.id::text,
		       u.status = 'active' AND (u.locked_until IS NULL OR u.locked_until < NOW()),
		       u.email_verified,
		       -- One set up through a company sign-in does not count for the console.
		       EXISTS (SELECT 1 FROM user_mfa m WHERE m.user_id = u.id AND m.enabled AND NOT m.organization_only),
		       EXISTS (SELECT 1 FROM admin_users a WHERE a.user_id = u.id OR lower(a.email) = $1),
		       EXISTS (SELECT 1 FROM admin_promotions p WHERE p.user_id = u.id AND p.status = 'pending' AND p.expires_at > NOW())
		FROM users u WHERE lower(u.email) = $1`, o.Email).
		Scan(&userID, &active, &verified, &twoStep, &isAdmin, &pending)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("no account has the email %s. Create a new administrator with `bootstrap-admin invite` instead", o.Email)
	case err != nil:
		return fmt.Errorf("looking up %s: %w", o.Email, err)
	case !active:
		return fmt.Errorf("the account %s is suspended or cannot sign in", o.Email)
	case !verified:
		return fmt.Errorf("the account %s has not confirmed its email yet. Ask them to confirm it first", o.Email)
	case !twoStep:
		return fmt.Errorf("the account %s has no two-step sign-in. Ask them to turn on 2FA in their account first", o.Email)
	case isAdmin:
		return fmt.Errorf("%s is already a platform administrator", o.Email)
	case pending:
		return fmt.Errorf("the account %s already has a promotion waiting to be accepted", o.Email)
	}

	promotionID := shared.NewID()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO admin_promotions (id, user_id, email, role, token_hash, reason, status, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8)`,
		promotionID.String(), userID, o.Email, o.Role, crypto.HashToken(token), o.Reason, now, expires); err != nil {
		return fmt.Errorf("storing the promotion: %w", err)
	}
	uid, err := shared.IDFromString(userID)
	if err != nil {
		return fmt.Errorf("reading the account id: %w", err)
	}
	actor := o.Actor.normalized()
	entry := &admin.AuditLog{
		ID:           shared.NewID(),
		AdminEmail:   AuditActor,
		Action:       AuditActionPromotionRequested,
		ResourceType: "user",
		ResourceID:   &uid,
		ResourceName: o.Email,
		RequestBody: map[string]any{
			"actor": AuditActor, "os_user": actor.OSUser, "hostname": actor.Hostname,
			"promotion_id": promotionID.String(), "role": o.Role, "reason": o.Reason,
			"expires_at": expires.UTC().Format(time.RFC3339), "accept_link_disclosed": "host terminal",
		},
		UserAgent: AuditActor,
		Success:   true,
		Severity:  admin.SeverityHigh,
		CreatedAt: now,
	}
	if err := postgres.CreateAdminAuditLogTx(ctx, tx, entry); err != nil {
		return fmt.Errorf("writing the admin audit entry: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storing the promotion: %w", err)
	}

	fmt.Fprintln(out)
	fmt.Fprintln(out, "=== Promotion waiting for the account ===")
	fmt.Fprintf(out, "  Email: %s\n", o.Email)
	fmt.Fprintf(out, "  Role:  %s\n", o.Role)
	fmt.Fprintf(out, "  Link:  %s\n", promotionLinkURL(o.UIBaseURL, token))
	fmt.Fprintf(out, "  Shown once, valid %d hours, single use. Hand it only to %s.\n", int(admin.PromotionTTL.Hours()), o.Email)
	fmt.Fprintln(out, "  They open it signed in to that account and confirm with a code from their authenticator app.")
	fmt.Fprintln(out, "  They become an administrator at their first sign-in on the admin console.")
	notifyPromotion(ctx, db, o, actor, out)
	return nil
}

// promotionLinkURL is the main-site accept page; the token is in the fragment.
func promotionLinkURL(base, token string) string {
	base = strings.TrimSuffix(strings.TrimSpace(base), "/")
	if base == "" {
		base = "<ui-url>"
	}
	return base + "/admin-promotion#token=" + token
}

// notifyPromotion tells every active administrator. It never fails the run.
func notifyPromotion(ctx context.Context, db *sql.DB, o PromoteOptions, actor Actor, out io.Writer) {
	recipients, err := otherActiveAdmins(ctx, db, []string{})
	if err != nil {
		fmt.Fprintf(out, "WARNING: could not list the administrators to notify them: %v\n", err)
		return
	}
	if o.Logger != nil {
		o.Logger.Warn("platform administrator promotion requested by bootstrap-admin",
			"alert", adminconsole.AlertRosterChange,
			"actor", AuditActor,
			"os_user", actor.OSUser,
			"hostname", actor.Hostname,
			"notified", len(recipients),
		)
	}
	if len(recipients) == 0 {
		return
	}
	if o.Notifier == nil {
		fmt.Fprintln(out)
		fmt.Fprintf(out, "WARNING: platform e-mail is not configured, so the %d active administrator(s) were not emailed.\n", len(recipients))
		fmt.Fprintln(out, "The request is in the admin audit log (console: Audit log; bootstrap-admin verify-audit).")
		return
	}
	err = o.Notifier.NotifyRosterChange(ctx, adminconsole.RosterChange{
		Kind: adminconsole.RosterAdminPromotion,
		Summary: fmt.Sprintf("asked to make the existing account %s a %s (they must accept with their own two-step sign-in within %d hours); the accept link was shown on the host",
			o.Email, adminconsole.RoleLabel(admin.AdminRole(o.Role)), int(admin.PromotionTTL.Hours())),
		ActorEmail: AuditActor + " (OS user " + actor.OSUser + ")",
		IP:         "command line on " + actor.Hostname,
		At:         time.Now(),
		Recipients: recipients,
		Via:        "with the bootstrap-admin command on host " + actor.Hostname,
	})
	if err != nil {
		fmt.Fprintf(out, "WARNING: the administrators could not be emailed (%v). The request is in the admin audit log.\n", err)
		return
	}
	fmt.Fprintf(out, "The %d active administrator(s) were emailed about this request.\n", len(recipients))
}
