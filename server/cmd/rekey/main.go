// Command rekey re-encrypts every value stored under APP_ENCRYPTION_KEY with a
// new key, in one database transaction. See internal/app/rekey for the list of
// locations and docs/deployment/encryption-key-rotation.md for the runbook.
//
// The keys are read from the environment only, never from flags, so they do
// not appear in shell history or the process list, and they are never printed:
//
//	DATABASE_URL     postgres connection string; when unset it is built from
//	                 the server's DB_HOST, DB_PORT, DB_USER, DB_PASSWORD,
//	                 DB_NAME and DB_SSLMODE (DB_MIGRATE_USER/DB_MIGRATE_PASSWORD
//	                 instead of DB_USER/DB_PASSWORD when set), so it runs
//	                 as-is inside the API container
//	REKEY_OLD_KEY    the key the values are encrypted with now
//	REKEY_NEW_KEY    the key to re-encrypt them with
//	REKEY_OLD_KEY_FORMAT / REKEY_NEW_KEY_FORMAT  optional: hex|base64|raw
//	                 (default: detected from the length, like the server)
//	APP_CONTENT_SIGNING_KEY, APP_TEMPLATE_SIGNING_KEY  the server's values,
//	                 as set in the API container; unset means the keys are
//	                 derived from the encryption key and change with it
//
// Usage:
//
//	rekey            dry run: re-encrypt inside a transaction, report, roll back
//	rekey -apply     the same, then commit. Refused while sensors hold
//	                 signing keys that would change with the encryption key
//	                 (APP_CONTENT_SIGNING_KEY or APP_TEMPLATE_SIGNING_KEY
//	                 unset), unless -accept-sensor-re-pair is given
//	rekey -write-signing-keys DIR
//	                 write the signing keys the old key derives today
//	                 (REKEY_OLD_KEY) into DIR, one file per unset variable,
//	                 mode 600, never printed; set them on the API before the
//	                 rotation so paired sensors keep working. No database.
//	rekey -status    count the active API keys, SCIM tokens and sensor keys
//	                 not yet re-hashed under the current key (reads the
//	                 server's APP_ENCRYPTION_KEY and SENSOR_KEY_PEPPER). They
//	                 are re-hashed on their next use; remove
//	                 APP_ENCRYPTION_KEY_PREVIOUS when the total is 0. Exit 3
//	                 while it is not.
//
// Exit status: 0 success, 1 a value neither key opens (or OLD-key ciphertext
// outside the known locations; nothing committed), 2 usage or connection error,
// 4 refused because paired sensors hold keys the rotation would change
// (nothing written).
package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/rekey"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
)

func main() {
	apply := flag.Bool("apply", false, "commit the re-encryption (default is a dry run that rolls back)")
	dryRun := flag.Bool("dry-run", false, "report only and roll back (the default; cannot be combined with -apply)")
	sweep := flag.Bool("sweep", true, "also scan every text/bytea/jsonb column for OLD-key ciphertext outside the known locations")
	timeout := flag.Duration("timeout", 10*time.Minute, "overall time limit")
	status := flag.Bool("status", false, "count tokens still hashed with a previous key and exit")
	acceptRePair := flag.Bool("accept-sensor-re-pair", false,
		"apply although paired sensors hold signing keys derived from the old key; every such sensor must be paired again (and its template keys updated) afterwards")
	writeKeys := flag.String("write-signing-keys", "", "write the signing keys REKEY_OLD_KEY derives into this directory (mode 600) and exit")
	flag.Parse()

	if *status {
		os.Exit(runStatus(*timeout))
	}
	if *writeKeys != "" {
		os.Exit(runWriteSigningKeys(*writeKeys))
	}

	if *apply && *dryRun {
		fail(2, "-apply and -dry-run are mutually exclusive")
	}
	dbURL := databaseURL()
	keys := rekey.Keys{
		Old: os.Getenv("REKEY_OLD_KEY"), OldFormat: os.Getenv("REKEY_OLD_KEY_FORMAT"),
		New: os.Getenv("REKEY_NEW_KEY"), NewFormat: os.Getenv("REKEY_NEW_KEY_FORMAT"),
	}
	if dbURL == "" || keys.Old == "" || keys.New == "" {
		fail(2, "DATABASE_URL (or DB_HOST/DB_*), REKEY_OLD_KEY and REKEY_NEW_KEY must be set in the environment")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		fail(2, "open database: "+err.Error())
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		fail(2, "connect database: "+err.Error())
	}

	mode := "DRY RUN (rolled back)"
	if *apply {
		mode = "APPLY"
	}
	fmt.Printf("rekey: %s\n\n", mode)

	rep, err := rekey.Run(ctx, db, keys, rekey.Options{
		Apply: *apply, Sweep: *sweep, AcceptSensorRePair: *acceptRePair,
		SigningKeys: rekey.SigningKeys{
			Content:  os.Getenv("APP_CONTENT_SIGNING_KEY"),
			Template: os.Getenv("APP_TEMPLATE_SIGNING_KEY"),
		},
	})
	if errors.Is(err, rekey.ErrSensorKeysChange) {
		printPinned(os.Stderr, rep.Pinned)
		printRefusal(rep.Pinned)
		os.Exit(4)
	}
	if rep != nil {
		printReport(rep)
		printPinned(os.Stdout, rep.Pinned)
	}
	switch {
	case errors.Is(err, rekey.ErrFailures):
		fail(1, err.Error())
	case err != nil:
		fail(2, err.Error())
	}
	if rep.Committed {
		fmt.Println("\ncommitted. Set APP_ENCRYPTION_KEY to the new key; keep the old one in APP_ENCRYPTION_KEY_PREVIOUS until `rekey -status` reports 0 (tokens are re-hashed on their next use).")
	} else {
		fmt.Println("\nnothing written (dry run). Re-run with -apply to commit.")
	}
}

func printReport(rep *rekey.Report) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "LOCATION\tRE-ENCRYPTED\tALREADY NEW\tNOT CIPHERTEXT\tFAILED")
	for _, c := range rep.Counts {
		if c.Absent {
			_, _ = fmt.Fprintf(w, "%s\t-\t-\t-\t-\t(not in this schema)\n", c.Location)
			continue
		}
		_, _ = fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\n", c.Location, c.Rekeyed, c.Already, c.NotCipher, c.Failed)
	}
	r, a, f := rep.Total()
	_, _ = fmt.Fprintf(w, "TOTAL\t%d\t%d\t%d\t%d\n", r, a, len(rep.NotCipher), f)
	_ = w.Flush()
	for _, f := range rep.Failures {
		fmt.Printf("FAILED   %s row %s: %s\n", f.Location, f.Key, f.Reason)
	}
	for _, f := range rep.NotCipher {
		fmt.Printf("SKIPPED  %s row %s: %s\n", f.Location, f.Key, f.Reason)
	}
	for _, f := range rep.Unlisted {
		fmt.Printf("UNLISTED %s (%s): %s\n", f.Location, f.Key, f.Reason)
	}
}

// runStatus prints how many active tokens still verify only through an
// earlier pepper and returns the exit code (0 when none, 3 otherwise).
func runStatus(timeout time.Duration) int {
	key := os.Getenv("APP_ENCRYPTION_KEY")
	dbURL := databaseURL()
	if dbURL == "" || key == "" {
		fail(2, "-status needs DATABASE_URL (or DB_*) and the server's APP_ENCRYPTION_KEY in the environment")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		fail(2, "open database: "+err.Error())
	}
	defer db.Close()
	sensorPepper, _ := sensorapp.SensorKeyPeppers(os.Getenv("SENSOR_KEY_PEPPER"), key)
	counts, err := postgres.TokensNotUnderPepper(ctx, &postgres.DB{DB: db}, postgres.TokenPepperIDs{
		APIKey: crypto.PepperID(key), SCIM: crypto.PepperID(key), Sensor: crypto.PepperID(sensorPepper),
	})
	if err != nil {
		fail(2, err.Error())
	}
	total := 0
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "TABLE\tACTIVE TOKENS NOT UNDER THE CURRENT KEY")
	for _, t := range []string{"api_keys", "scim_tokens", "sensors", "sensor_api_keys"} {
		_, _ = fmt.Fprintf(w, "%s\t%d\n", t, counts[t])
		total += counts[t]
	}
	_, _ = fmt.Fprintf(w, "TOTAL\t%d\n", total)
	_ = w.Flush()
	if total > 0 {
		fmt.Println("\nThese still need APP_ENCRYPTION_KEY_PREVIOUS. Each is re-hashed the next time it is used; tokens that are never used again must be re-issued (or revoked) before the previous key is removed.")
		return 3
	}
	fmt.Println("\nNo active token depends on a previous key: APP_ENCRYPTION_KEY_PREVIOUS can be removed.")
	return 0
}

// databaseURL returns DATABASE_URL, else a URL built from the server's DB_*
// variables (the password is escaped and never printed).
func databaseURL() string {
	if v := os.Getenv("DATABASE_URL"); v != "" {
		return v
	}
	host := os.Getenv("DB_HOST")
	if host == "" {
		return ""
	}
	get := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	u := url.URL{
		Scheme:   "postgres",
		User:     dbUserinfo(get),
		Host:     host + ":" + get("DB_PORT", "5432"),
		Path:     "/" + get("DB_NAME", "openctem"),
		RawQuery: "sslmode=" + url.QueryEscape(get("DB_SSLMODE", "disable")),
	}
	return u.String()
}

// dbUserinfo picks the role: DB_MIGRATE_USER (the schema owner) when roles are
// split (neither the app role nor the console role can touch every
// location, and the re-encryption is one transaction over all of them), else
// DB_USER.
func dbUserinfo(get func(k, def string) string) *url.Userinfo {
	if u := os.Getenv("DB_MIGRATE_USER"); u != "" {
		return url.UserPassword(u, os.Getenv("DB_MIGRATE_PASSWORD"))
	}
	return url.UserPassword(get("DB_USER", "openctem"), os.Getenv("DB_PASSWORD"))
}

func fail(code int, msg string) {
	if !strings.HasPrefix(msg, "rekey:") {
		msg = "rekey: " + msg
	}
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(code)
}
