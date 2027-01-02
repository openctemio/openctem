package bootstrapadmin

// `bootstrap-admin sensor-token` gives an install a single-use instance
// enrollment token for its bundled sensor, which then enrolls as a shared
// sensor (server/docs/rfcs/RFC-100-shared-sensors.md §7). The API image ships it as
// /app/bootstrap-admin; the compose and Helm installs run it once the
// migrations are applied.
//
//	# Register the value the install generated and gave the sensor as a secret
//	SENSOR_INSTANCE_ENROLLMENT_TOKEN=octe_... \
//	  bootstrap-admin sensor-token -from-env SENSOR_INSTANCE_ENROLLMENT_TOKEN -name bundled-sensor
//	# A new install whose bundled sensor relays the feeds (zero egress):
//	# relay mode, the sensor designated once it enrolls with this token
//	  bootstrap-admin sensor-token -from-env SENSOR_INSTANCE_ENROLLMENT_TOKEN -feed-relay
//	# Or mint one and print it once (an operator enrolling a sensor by hand)
//	  bootstrap-admin sensor-token -name central-01 -reason "central scanner"
//	# A feed relay sensor on another host: print one block to paste there,
//	# with a fresh token (30 minutes), the platform URL and the job signer's
//	# public key read on this host (never from the API)
//	  bootstrap-admin sensor-token -feed-relay -print-run-command \
//	    -api-url https://ctem.example.com -signer-pub "$(signer pubkey)" \
//	    -image ghcr.io/openctemio/sensor:<version>-relay
//
// -feed-relay records the token as a relay token: the sensor that enrolls
// with it is designated as a feed relay once it reports feed.relay@1, while
// fewer than three are designated (past that it is enrolled, not
// designated, and the console says so). A new installation (feed delivery
// never set) starts in relay mode; an existing one keeps its mode.
//
// -position says where the sensor stands (docs/architecture/sensors.md). The
// bundled sensor runs next to the platform, so it is registered as inside
// unless told otherwise; a feed relay and a token for another host are not.
//
// It needs DATABASE_URL (or DB_*) and the API's APP_ENCRYPTION_KEY (and
// SENSOR_KEY_PEPPER when the API sets one): the token is stored as the keyed
// hash the API checks. The token lives at most an hour and is spent by the
// first sensor that presents it; a value already registered is reported and
// left alone, so an install can run the step again. Each new token writes a
// console audit row (actor "bootstrap").

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/feedrelay"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/app/sensorpairing"
	"github.com/openctemio/openctem/server/internal/app/vulnfeed"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatintel"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// tokenPosition is the position the token gives its sensor: the one asked
// for, else inside for the sensor the install ships next to the platform.
func tokenPosition(asked string, bundled bool) sensordom.Position {
	if asked == "" && bundled {
		return sensordom.PositionInside
	}
	return sensordom.Position(asked)
}

func runSensorToken(args []string) int {
	fs := flag.NewFlagSet("sensor-token", flag.ContinueOnError)
	dbURL := fs.String("db", "", "Database URL (or set DATABASE_URL env)")
	fromEnv := fs.String("from-env", "", "Register the token in this environment variable instead of minting one")
	name := fs.String("name", "", "Name the shared sensor gets (default: its host name)")
	reason := fs.String("reason", "bundled sensor of the install", "Why the token is issued (audited)")
	ttl := fs.Duration("ttl", time.Hour, "Lifetime, 5m to 1h")
	feedRelay := fs.Bool("feed-relay", false, "A feed relay sensor: designated as a relay when it enrolls (one to three); a new install (feed delivery never set) starts in relay mode")
	position := fs.String("position", "", "Where the sensor stands: inside (the network it scans) or outside (on the internet). Default: inside for the bundled sensor (-from-env without -feed-relay), else not set")
	printRun := fs.Bool("print-run-command", false, "With -feed-relay: print the command to paste on the relay host instead of the bare token")
	apiURL := fs.String("api-url", "", "With -print-run-command: the platform URL sensors reach (default: APP_URL)")
	signerPub := fs.String("signer-pub", "", "With -print-run-command: the job signer's public key (base64, from `openctem-signer pubkey`)")
	signerPubFile := fs.String("signer-pub-file", "", "With -print-run-command: a file holding the job signer's public key (the signer's signer.pub)")
	image := fs.String("image", os.Getenv("SENSOR_RELAY_IMAGE"), "With -print-run-command: the sensor's relay image (default: SENSOR_RELAY_IMAGE)")
	caFile := fs.String("ca-file", "", "With -print-run-command: the platform's private root CA (PEM); the relay pins its SHA-256")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var run *relayRunParams
	if *printRun {
		p, err := relayRunInput(*feedRelay, *fromEnv, firstNonEmpty(*apiURL, os.Getenv("APP_URL")), *signerPub, *signerPubFile, *image, *caFile, *name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sensor-token: %v\n", err)
			return 2
		}
		run = p
		applyRelayDefaults(fs, ttl, reason)
	}
	key := os.Getenv("APP_ENCRYPTION_KEY")
	if key == "" {
		fmt.Fprintln(os.Stderr, "sensor-token: APP_ENCRYPTION_KEY (the API's) is required")
		return 2
	}
	databaseURL := firstNonEmpty(*dbURL, os.Getenv("DATABASE_URL"), databaseURLFromParts())
	if databaseURL == "" {
		fmt.Fprintln(os.Stderr, "sensor-token: database URL required (-db, DATABASE_URL or DB_* env vars)")
		return 2
	}
	var token string
	if *fromEnv != "" {
		if token = os.Getenv(*fromEnv); token == "" {
			fmt.Fprintf(os.Stderr, "sensor-token: %s is empty\n", *fromEnv)
			return 2
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := sql.Open("postgres", databaseURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sensor-token: %v\n", err)
		return 1
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "sensor-token: database: %v\n", err)
		return 1
	}
	pepper, _ := sensorapp.SensorKeyPeppers(os.Getenv("SENSOR_KEY_PEPPER"), key)
	log := logger.New(logger.Config{Level: "warn", Format: "text", Output: os.Stderr})
	pdb := &postgres.DB{DB: db}
	svc, err := sensorpairing.NewService(postgres.NewSensorPairingRepository(pdb), postgres.NewSensorRepository(pdb), key, pepper, log)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sensor-token: %v\n", err)
		return 1
	}
	svc.SetAdminAudit(postgres.NewAuditLogRepository(pdb))
	in := sensorpairing.IssueInstanceTokenInput{Name: *name, Reason: *reason, TTL: *ttl,
		Position: tokenPosition(*position, *fromEnv != "" && !*feedRelay)}

	if token != "" {
		out, err := svc.RegisterInstanceToken(ctx, token, in)
		switch {
		case errors.Is(err, shared.ErrConflict):
			fmt.Fprintf(os.Stderr, "sensor-token: the value in %s is already registered; nothing changed\n", *fromEnv)
			return 0
		case err != nil:
			fmt.Fprintf(os.Stderr, "sensor-token: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "Registered shared sensor enrollment token %s (from %s), valid until %s.\n",
			out.ID, *fromEnv, out.ExpiresAt.Format(time.RFC3339))
		if *feedRelay {
			return registerRelay(ctx, pdb, out, *reason)
		}
		return 0
	}
	out, err := svc.IssueInstanceToken(ctx, in)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sensor-token: %v\n", err)
		return 1
	}
	if *feedRelay {
		if rc := registerRelay(ctx, pdb, out, *reason); rc != 0 {
			return rc
		}
	}
	if run != nil {
		run.Token, run.ExpiresAt = out.Token, out.ExpiresAt
		text, err := relayRunCommand(*run)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sensor-token: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "Feed relay sensor token %s, single use, valid until %s. Paste the block below on the relay host:\n",
			out.ID, out.ExpiresAt.Format(time.RFC3339))
		fmt.Print(text)
		return 0
	}
	fmt.Fprintf(os.Stderr, "Shared sensor enrollment token %s, single use, valid until %s. Shown once:\n",
		out.ID, out.ExpiresAt.Format(time.RFC3339))
	fmt.Println(out.Token)
	return 0
}

// registerRelay records the token as a relay token: its sensor is
// designated as a feed relay when it enrolls (the API's feed relay
// controller does it, with a critical audit row). A new installation (feed
// delivery never set, the vulnerability feed never delivered) starts in
// relay mode; an existing one keeps its mode.
// Both writes are audited (actor "bootstrap").
func registerRelay(ctx context.Context, pdb *postgres.DB, out *sensorpairing.IssuedInstanceToken, reason string) int {
	delivered, err := feedDelivered(ctx, postgres.NewThreatIntelRepository(pdb).SyncStatus())
	if err != nil {
		fmt.Fprintf(os.Stderr, "sensor-token: feed delivery: %v\n", err)
		return 1
	}
	seeded, err := feedrelay.RegisterRelayToken(ctx, postgres.NewPlatformSettingRepository(pdb),
		feedrelay.RelayToken{ID: out.ID.String(), ExpiresAt: out.ExpiresAt, Reason: reason}, delivered, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(os.Stderr, "sensor-token: feed delivery: %v\n", err)
		return 1
	}
	audit := postgres.NewAuditLogRepository(pdb)
	write := func(action string, body map[string]any) {
		entry := admin.NewAuditLogBuilder(nil, action).Resource("platform_setting", nil, feedrelay.ModeKey).
			Request("", "", body).Response(200).High().Build()
		entry.AdminEmail = "bootstrap"
		if err := audit.Create(ctx, entry); err != nil {
			fmt.Fprintf(os.Stderr, "sensor-token: feed delivery audit: %v\n", err)
		}
	}
	write(feedrelay.ActionRelayTokenIssued, map[string]any{"token_id": out.ID.String(), "reason": reason,
		"expires_at": out.ExpiresAt.UTC().Format(time.RFC3339)})
	if seeded {
		write(feedrelay.ActionChanged, map[string]any{"mode": feedrelay.ModeRelay, "bootstrap_token_id": out.ID.String()})
		fmt.Fprintln(os.Stderr, "Feed delivery: relay mode (new installation); the relay sensor is designated once it enrolls.")
		return 0
	}
	fmt.Fprintln(os.Stderr, "Feed delivery: the relay sensor is designated once it enrolls (at most three relays); the feed delivery mode is unchanged.")
	return 0
}

// feedDelivered reports whether the vulnerability feed was ever imported.
func feedDelivered(ctx context.Context, status threatintel.SyncStatusRepository) (bool, error) {
	st, err := status.GetBySource(ctx, vulnfeed.SourceName)
	if errors.Is(err, threatintel.ErrSyncStatusNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	at, _ := st.Metadata()[threatintel.MetaLastSuccessAt].(string)
	return at != "", nil
}

// relayRunInput checks the -print-run-command flags before anything is
// written.
func relayRunInput(feedRelay bool, fromEnv, apiURL, signerPub, signerPubFile, image, caFile, name string) (*relayRunParams, error) {
	if !feedRelay {
		return nil, errors.New("-print-run-command needs -feed-relay")
	}
	if fromEnv != "" {
		return nil, errors.New("-print-run-command mints a fresh token; leave out -from-env")
	}
	api, err := normalizeAPIURL(apiURL)
	if err != nil {
		return nil, err
	}
	key, err := readSigningKey(signerPub, signerPubFile)
	if err != nil {
		return nil, err
	}
	ca, err := caFingerprint(caFile)
	if err != nil {
		return nil, err
	}
	p := &relayRunParams{APIURL: api, SigningKey: key, Image: strings.TrimSpace(image), Name: name, CASHA256: ca,
		Token: "octe_" + strings.Repeat("0", 49)}
	if err := p.validate(); err != nil {
		return nil, err
	}
	p.Token = ""
	return p, nil
}

// relayRunTTL is the default lifetime of a printed relay token: long
// enough to reach the relay host, short enough to be useless if the block
// leaks later.
const relayRunTTL = 30 * time.Minute

// applyRelayDefaults sets the printed command's lifetime and reason unless
// they were given.
func applyRelayDefaults(fs *flag.FlagSet, ttl *time.Duration, reason *string) {
	if !flagSet(fs, "ttl") {
		*ttl = relayRunTTL
	}
	if !flagSet(fs, "reason") {
		*reason = "feed relay sensor on another host"
	}
}

// flagSet reports whether the flag was given.
func flagSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) { found = found || f.Name == name })
	return found
}
