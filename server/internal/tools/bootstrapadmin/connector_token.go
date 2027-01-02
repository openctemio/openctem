package bootstrapadmin

// `bootstrap-admin connector-token` gives the installation's own Tenable.sc
// connector ("This platform" in the integration dialog) its enrollment
// token: a single-use organization enrollment token of the installation's
// one organization, approved automatically in the name of its first owner,
// with the scan connector grant. It records the token's id, so the sensor
// that enrolls with it is designated as the installation's own connector
// (an audited, trusted connector grant that may receive credentials; see
// internal/app/bundledconnector). The token is printed once on stdout; the
// installer hands it to the connector container (SENSOR_ENROLLMENT_TOKEN).
//
//	bootstrap-admin connector-token                 # mint, record, print
//	bootstrap-admin connector-token -if-missing     # nothing when a connector is designated
//	bootstrap-admin connector-token -if-missing -optional \
//	    -from-env TENABLE_CONNECTOR_ENROLLMENT_TOKEN -ttl 720h
//	    # register the token the installer generated (the installers' form)
//
// With -from-env the token is the one the installer generated and gave the
// connector container (octe_ and 49 letters or digits): its keyed hash is
// stored, nothing is printed, and a run with the same value finds it stored
// and changes nothing, so installers run it at every start.
//
// The token is for the organization "This platform" is named for (admin
// console, platform sensors). While nobody has chosen, an installation with
// exactly one organization names it; with no organization, several and none
// named, or the choice removed, it writes nothing and exits 3 (0 with
// -optional, so an installer step does not fail). It needs DATABASE_URL (or
// DB_*) and the API's APP_ENCRYPTION_KEY (and SENSOR_KEY_PEPPER when the API
// sets one).

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/bundledconnector"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/app/sensorpairing"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Exit codes of connector-token besides 0, 1 and 2: there is no organization
// "This platform" is for (none yet, or none named).
const exitConnectorNotApplicable = 3

// toolLogLevel and toolLogFormat are the logging of the host tools.
const toolLogLevel = "warn"

const toolLogFormat = "text"

// bundledConnectorProfile is the grant the token presets: Tenable.sc
// connector jobs only (designation then trusts it and allows credentials).
const bundledConnectorProfile = sensordom.ProfileScanConnector + ":tenable"

func runConnectorToken(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("connector-token", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbURL := fs.String("db", "", "Database URL (or set DATABASE_URL env)")
	name := fs.String("name", "platform-tenable-sc", "Name of the token (the connector proposes its own name when it pairs)")
	ttl := fs.Duration("ttl", 24*time.Hour, "Lifetime of the token, 1h to 720h")
	ifMissing := fs.Bool("if-missing", false, "Print nothing and succeed when a connector is already designated")
	fromEnv := fs.String("from-env", "", "Register the token in this environment variable instead of minting one")
	optional := fs.Bool("optional", false, "Succeed with a notice when no organization is named for \"This platform\"")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var given string
	if *fromEnv != "" {
		if given = strings.TrimSpace(os.Getenv(*fromEnv)); given == "" {
			fmt.Fprintf(stderr, "connector-token: %s is empty\n", *fromEnv)
			return 2
		}
	}
	key := os.Getenv("APP_ENCRYPTION_KEY")
	if key == "" {
		fmt.Fprintln(stderr, "connector-token: APP_ENCRYPTION_KEY (the API's) is required")
		return 2
	}
	databaseURL := firstNonEmpty(*dbURL, os.Getenv("DATABASE_URL"), databaseURLFromParts())
	if databaseURL == "" {
		fmt.Fprintln(stderr, "connector-token: database URL required (-db, DATABASE_URL or DB_* env vars)")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := sql.Open("postgres", databaseURL)
	if err != nil {
		fmt.Fprintf(stderr, "connector-token: %v\n", err)
		return 1
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		fmt.Fprintf(stderr, "connector-token: database: %v\n", err)
		return 1
	}
	pdb := &postgres.DB{DB: db}
	log := logger.New(logger.Config{Level: toolLogLevel, Format: toolLogFormat, Output: stderr})

	settings := postgres.NewPlatformSettingRepository(pdb)
	cur, meta, err := consolesetting.NewStore[bundledconnector.Setting](settings, bundledconnector.SettingKey).Fresh(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "connector-token: %v\n", err)
		return 1
	}
	tenantID, owner, rc := connectorOrganization(ctx, pdb, cur, stderr)
	if rc == exitConnectorNotApplicable && *optional {
		fmt.Fprintln(stderr, "connector-token: nothing registered; the installation's Tenable.sc connector stays idle.")
		return 0
	}
	if rc != 0 {
		return rc
	}
	if *ifMissing && meta.Stored && cur.Named && cur.TenantID == tenantID.String() && cur.SensorID != "" {
		fmt.Fprintln(stderr, "connector-token: the installation's Tenable.sc connector is already enrolled; nothing to do.")
		return 0
	}

	pepper, _ := sensorapp.SensorKeyPeppers(os.Getenv("SENSOR_KEY_PEPPER"), key)
	pairings := postgres.NewSensorPairingRepository(pdb)
	svc, err := sensorpairing.NewService(pairings, postgres.NewSensorRepository(pdb), key, pepper, log)
	if err != nil {
		fmt.Fprintf(stderr, "connector-token: %v\n", err)
		return 1
	}
	svc.SetEnrollmentTokens(pairings)
	svc.SetAudit(auditapp.NewAuditService(postgres.NewAuditRepository(pdb), log))
	actor := sensorpairing.Actor{TenantID: tenantID, UserID: owner, Email: "system: installer (bootstrap-admin connector-token)"}
	in := sensorpairing.CreateEnrollmentTokenInput{
		Name: *name, TTL: *ttl, MaxUses: 1, SensorType: sensordom.SensorTypeWorker, GrantProfile: bundledConnectorProfile,
		Labels: map[string]string{"openctem.io/role": "bundled-connector"},
	}
	var view *sensorpairing.EnrollmentTokenView
	if given != "" {
		var existing bool
		view, existing, err = svc.RegisterEnrollmentToken(ctx, actor, in, given)
		if errors.Is(err, shared.ErrConflict) {
			// A token is unique across the installation: this one was
			// registered for the organization that had the connector before.
			fmt.Fprintln(stderr, "connector-token: the installer's token belongs to another organization: run ./tenable-connector.sh")
			if *optional {
				return 0
			}
			return exitConnectorNotApplicable
		}
		if err != nil {
			fmt.Fprintf(stderr, "connector-token: %v\n", err)
			return 1
		}
		if existing {
			return registeredAlready(ctx, settings, tenantID, view, stderr)
		}
	} else {
		view, err = svc.CreateEnrollmentToken(ctx, actor, in)
	}
	if err != nil {
		fmt.Fprintf(stderr, "connector-token: %v\n", err)
		return 1
	}
	tokID, err := shared.IDFromString(view.ID)
	if err != nil {
		fmt.Fprintf(stderr, "connector-token: %v\n", err)
		return 1
	}
	if err := bundledconnector.RegisterToken(ctx, settings, tenantID, tokID, view.ExpiresAt); err != nil {
		fmt.Fprintf(stderr, "connector-token: record the token: %v\n", err)
		return 1
	}
	if given != "" {
		fmt.Fprintf(stderr, "connector-token: registered the installer's Tenable.sc connector enrollment token %s, single use, valid until %s.\n",
			view.ID, view.ExpiresAt.Format(time.RFC3339))
		return 0
	}
	fmt.Fprintf(stderr, "Tenable.sc connector enrollment token %s for the installation's organization, single use, valid until %s. Shown once:\n",
		view.ID, view.ExpiresAt.Format(time.RFC3339))
	fmt.Fprintln(stdout, view.Token)
	return 0
}

// registeredAlready handles a -from-env token stored by an earlier run: it
// is recorded again (the setting may have been replaced by a minted token
// since), or, spent or expired without a connector, the operator is told to
// generate a new value. The token's value is never printed.
func registeredAlready(ctx context.Context, settings *postgres.PlatformSettingRepository, tenantID shared.ID,
	view *sensorpairing.EnrollmentTokenView, stderr io.Writer) int {
	switch {
	case view.UseCount > 0:
		// Spent (it may have expired since): the connector enrolled with it.
		fmt.Fprintln(stderr, "connector-token: the installer's token was used; the connector enrolled with it.")
		return 0
	case view.State == sensordom.EnrollmentTokenActive:
		tokID, err := shared.IDFromString(view.ID)
		if err != nil {
			fmt.Fprintf(stderr, "connector-token: %v\n", err)
			return 1
		}
		if err := bundledconnector.RegisterToken(ctx, settings, tenantID, tokID, view.ExpiresAt); err != nil {
			fmt.Fprintf(stderr, "connector-token: record the token: %v\n", err)
			return 1
		}
		fmt.Fprintln(stderr, "connector-token: the installer's token is registered and waits for the connector.")
		return 0
	default:
		fmt.Fprintf(stderr, "connector-token: the installer's token is %s and was not used: put a new value "+
			"(octe_ and 49 letters or digits) in the connector's enrollment token setting and run the installer again.\n", view.State)
		return 1
	}
}

// connectorOrganization returns the organization the token is for and its
// first active owner, or an exit code with the reason printed: the named
// one, or, while nobody has chosen, the installation's only one.
func connectorOrganization(ctx context.Context, pdb *postgres.DB, set bundledconnector.Setting, stderr io.Writer) (shared.ID, shared.ID, int) {
	fail := func(err error) (shared.ID, shared.ID, int) {
		fmt.Fprintf(stderr, "connector-token: %v\n", err)
		return shared.ID{}, shared.ID{}, 1
	}
	refuse := func(why string) (shared.ID, shared.ID, int) {
		fmt.Fprintln(stderr, "connector-token: "+why)
		return shared.ID{}, shared.ID{}, exitConnectorNotApplicable
	}
	const choose = "choose the organization in the admin console, platform sensors"
	only := ""
	if set.Named {
		only = set.TenantID
	} else {
		n, err := postgres.NewTenantRepository(pdb).CountOrganizations(ctx)
		switch {
		case err != nil:
			return fail(err)
		case n == 0:
			return refuse("no organization yet: create the organization, then run this again")
		case set.NamedBy != "":
			return refuse("\"This platform\" is set to no organization: " + choose)
		case n > 1:
			return refuse("this installation has more than one organization and \"This platform\" is for one of them: " + choose)
		}
	}
	var tid, uid string
	err := pdb.QueryRowContext(ctx, `SELECT m.tenant_id, m.user_id FROM tenant_members m
		JOIN v_user_effective_role ver ON ver.user_id = m.user_id AND ver.tenant_id = m.tenant_id
		WHERE m.tenant_id <> $1::uuid AND ($2 = '' OR m.tenant_id::text = $2)
		  AND ver.role = 'owner' AND m.status = 'active'
		ORDER BY m.joined_at NULLS LAST, m.user_id LIMIT 1`, tenant.SystemTenantID, only).Scan(&tid, &uid)
	if errors.Is(err, sql.ErrNoRows) {
		return refuse("the organization has no active owner yet: finish its set-up, then run this again")
	}
	if err != nil {
		return fail(err)
	}
	t, err1 := shared.IDFromString(tid)
	u, err2 := shared.IDFromString(uid)
	if err1 != nil || err2 != nil {
		return fail(errors.New("unreadable organization or owner id"))
	}
	return t, u, 0
}
