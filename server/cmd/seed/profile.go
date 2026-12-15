package main

// Full-coverage synthetic seed (server/scripts/seeds/README.md).
//
//   seed -profile full    API steps, then the schema filler, then the report
//   seed -profile volume  prod-like row counts in the volume tenant (SQL COPY)
//   seed -profile fill    the schema filler only
//   seed -profile report  coverage report only
//
// Threat model: the seed writes synthetic data into a disposable review
// stack. It must never write into a real organization nor change the
// platform's own rows. Guards: the database may hold no organization other
// than the system tenant and seedfull-* ones (databaseGuard), the tenant slug
// must start with "seedfull-", every member of that tenant must have a
// synthetic e-mail address, and the database must be on a loopback address
// unless -allow-remote-db is given. Every filler write carries the synthetic
// tenant's id (or points at a row that does), so other tenants are never
// touched; platform-wide tables and platform rows (no tenant, or the system
// tenant) are only read, a child table without its own tenant_id never
// points at them, and generated values never set a system/built-in flag.

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// ProfileOptions are the flags of the profile modes.
type ProfileOptions struct {
	Profile       string
	TenantSlug    string
	VolumeSlug    string
	PeerSlug      string
	StateDir      string
	APIURL        string
	AdminAPIURL   string
	Seed          int64
	Rows          int
	Scale         float64
	FillQueues    bool
	AllowRemoteDB bool
	SkipAPI       bool
	SkipFill      bool
	NoTopUp       bool
	Steps         string
}

func registerProfileFlags() *ProfileOptions {
	o := &ProfileOptions{}
	flag.StringVar(&o.Profile, "profile", "", "full | volume | fill | catalog | probe | report (empty: run the -file SQL seed)")
	flag.StringVar(&o.TenantSlug, scopeTenant, "seedfull-synthetic", "synthetic tenant for full/fill (must start with seedfull-)")
	flag.StringVar(&o.VolumeSlug, "volume-tenant", "seedfull-volume", "synthetic tenant for volume")
	flag.StringVar(&o.PeerSlug, "peer-tenant", "seedfull-peer", "second synthetic tenant (cross-tenant checks)")
	flag.StringVar(&o.StateDir, "state", ".seedfull", "directory for credentials, error log and reports (0700)")
	flag.StringVar(&o.APIURL, modAPI, "http://127.0.0.1:18090/api/v1", "tenant API base URL")
	flag.StringVar(&o.AdminAPIURL, "admin-api", "http://127.0.0.1:18091/api/v1", "console admin API base URL")
	flag.Int64Var(&o.Seed, "seed", 20261206, "random seed (same seed, same data)")
	flag.IntVar(&o.Rows, "rows", 6, "filler base rows per table (enumerations raise it)")
	flag.Float64Var(&o.Scale, "scale", 1, "volume multiplier (1 = 50k assets, 500k findings, 1k scans, 100k audit rows)")
	flag.BoolVar(&o.FillQueues, "fill-queues", false, "also fill work-queue tables (workers will try to run the rows)")
	flag.BoolVar(&o.AllowRemoteDB, "allow-remote-db", false, "allow a non-loopback database host")
	flag.BoolVar(&o.SkipAPI, "skip-api", false, "full profile without the API steps")
	flag.BoolVar(&o.SkipFill, "skip-fill", false, "full profile without the schema filler and report")
	flag.BoolVar(&o.NoTopUp, "no-top-up", false, "do not add a maximal row to tables the API filled with empty columns")
	flag.StringVar(&o.Steps, "steps", "", "comma-separated API step names to run (default: all)")
	return o
}

var reSyntheticSlug = regexp.MustCompile(`^seedfull-[a-z0-9-]{1,40}$`)

// CheckSlug refuses a tenant that is not a synthetic seed tenant.
func CheckSlug(slug string) error {
	if !reSyntheticSlug.MatchString(slug) {
		return fmt.Errorf("tenant %q is not a synthetic seed tenant (must match %s)", slug, reSyntheticSlug)
	}
	return nil
}

// CheckDBURL refuses a non-loopback database unless allowed.
func CheckDBURL(raw string, allowRemote bool) error {
	if allowRemote {
		return nil
	}
	host := ""
	if strings.HasPrefix(raw, "postgres://") || strings.HasPrefix(raw, "postgresql://") {
		u, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("database URL: %w", err)
		}
		host = u.Hostname()
	} else {
		for _, kv := range strings.Fields(raw) {
			if strings.HasPrefix(kv, "host=") {
				host = strings.TrimPrefix(kv, "host=")
			}
		}
	}
	if host == "" || strings.HasPrefix(host, "/") || host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("database host %q is not loopback; pass -allow-remote-db for a disposable remote database", host)
}

// databaseGuard refuses a database that holds any organization other than
// the system tenant and synthetic seedfull-* ones: the seed is for a
// disposable review stack, never for a database with real organizations.
func databaseGuard(ctx context.Context, db *sql.DB) error {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM tenants WHERE id <> $1::uuid AND slug !~ $2`,
		systemTenantID, reSyntheticSlug.String()).Scan(&n)
	if err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	if n > 0 {
		return fmt.Errorf("the database holds %d organization(s) that are not seedfull-* tenants: refusing (use a disposable database)", n)
	}
	return nil
}

// writesData reports whether a profile writes to the database.
func writesData(profile string) bool {
	switch profile {
	case profileFull, "fill", "volume", "catalog":
		return true
	}
	return false
}

// tenantGuard resolves the tenant and refuses one that has a non-synthetic member.
func tenantGuard(ctx context.Context, db *sql.DB, slug string) (string, error) {
	if err := CheckSlug(slug); err != nil {
		return "", err
	}
	var id string
	err := db.QueryRowContext(ctx, "SELECT id::text FROM tenants WHERE slug = $1", slug).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("tenant %s does not exist (the API steps create it)", slug)
	}
	if err != nil {
		return "", err
	}
	if id == systemTenantID {
		return "", errors.New("the system tenant is never a seed tenant")
	}
	emails, err := queryStrings(ctx, db, `
SELECT u.email FROM tenant_members m JOIN users u ON u.id = m.user_id WHERE m.tenant_id = $1`, id)
	if err != nil {
		return "", err
	}
	if bad := nonSynthetic(emails); len(bad) > 0 {
		return "", fmt.Errorf("tenant %s has %d member(s) without a synthetic address: refusing", slug, len(bad))
	}
	return id, nil
}

// profileDatabaseURL checks the options a profile run needs before it opens
// the database, and answers the database URL.
func profileDatabaseURL(o *ProfileOptions) (string, error) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		return "", errors.New("DATABASE_URL is required")
	}
	if err := CheckDBURL(dbURL, o.AllowRemoteDB); err != nil {
		return "", err
	}
	for _, s := range []string{o.TenantSlug, o.VolumeSlug, o.PeerSlug} {
		if err := CheckSlug(s); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(o.StateDir, 0o700); err != nil {
		return "", err
	}
	return dbURL, nil
}

func runProfile(o *ProfileOptions) error {
	dbURL, err := profileDatabaseURL(o)
	if err != nil {
		return err
	}
	ctx := context.Background()
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(4)
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	if writesData(o.Profile) {
		if err := databaseGuard(ctx, db); err != nil {
			return err
		}
	}
	logf := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, time.Now().Format("15:04:05 ")+format+"\n", args...)
	}
	start := time.Now()
	switch o.Profile {
	case profileFull:
		if !o.SkipAPI {
			api := NewSeeder(o, logf)
			if sc, err := LoadSchema(ctx, db); err == nil {
				api.Schema = sc
			}
			if err := api.Run(ctx); err != nil {
				logf("api steps stopped: %v", err)
			}
		}
		if err := runCatalog(ctx, db, o, logf); err != nil {
			logf("catalog: %v", err)
		}
		if o.SkipFill {
			break
		}
		if err := runFill(ctx, db, o, o.TenantSlug, logf); err != nil {
			return err
		}
	case "catalog":
		if err := runCatalog(ctx, db, o, logf); err != nil {
			return err
		}
		if err := runReport(ctx, db, o, nil, logf); err != nil {
			return err
		}
	case "fill":
		if err := runFill(ctx, db, o, o.TenantSlug, logf); err != nil {
			return err
		}
	case "volume":
		if !o.SkipAPI {
			api := NewSeeder(o, logf)
			if err := api.EnsureTenants(ctx); err != nil {
				return err
			}
		}
		if err := runVolume(ctx, db, o, logf); err != nil {
			return err
		}
	case "probe":
		if err := NewSeeder(o, logf).Probe(ctx); err != nil {
			return err
		}
	case "report":
		if err := runReport(ctx, db, o, nil, logf); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown profile %q", o.Profile)
	}
	logf("profile %s done in %s", o.Profile, time.Since(start).Round(time.Second))
	return nil
}

func loadVocab(ctx context.Context, db *sql.DB, s *Schema) map[string][]string {
	vocab := map[string][]string{}
	for _, name := range s.SortedNames() {
		t := s.Tables[name]
		for _, c := range t.Columns {
			want := (c.UDT == "jsonb" || ((c.UDT == kText || c.UDT == "varchar" || c.UDT == "_text") && reCategorical.MatchString(c.Name))) && len(c.Enum) == 0
			if !want {
				continue
			}
			//nolint:gosec // G201: identifiers come from the catalog and are quoted
			q := fmt.Sprintf(`SELECT v FROM (SELECT DISTINCT %[1]s::text AS v FROM (SELECT %[1]s FROM %[2]s WHERE %[1]s IS NOT NULL LIMIT 2000) s) d
WHERE v NOT LIKE '%%seedfull%%' AND v NOT IN ('{}', '[]', '') AND length(v) < 4000 ORDER BY v LIMIT 12`, quoteIdent(c.Name), quoteIdent(name))
			if vals, err := queryStrings(ctx, db, q); err == nil && len(vals) > 0 {
				vocab[name+"."+c.Name] = vals
			}
		}
	}
	return vocab
}

func runFill(ctx context.Context, db *sql.DB, o *ProfileOptions, slug string, logf func(string, ...any)) error {
	tid, err := tenantGuard(ctx, db, slug)
	if err != nil {
		return err
	}
	s, err := LoadSchema(ctx, db)
	if err != nil {
		return err
	}
	gen := &ValueGen{Seed: o.Seed, Now: time.Now().UTC().Truncate(time.Hour), Vocab: loadVocab(ctx, db, s)}
	f := &Filler{DB: db, S: s, Gen: gen, TenantID: tid, TenantIDs: []string{tid}, Rows: o.Rows, FillQueues: o.FillQueues, TopUp: !o.NoTopUp, Log: logf}
	start := time.Now()
	if err := f.Run(ctx); err != nil {
		return err
	}
	logf("filler done in %s", time.Since(start).Round(time.Second))
	return runReport(ctx, db, o, f, logf)
}

func runReport(ctx context.Context, db *sql.DB, o *ProfileOptions, f *Filler, logf func(string, ...any)) error {
	s, err := LoadSchema(ctx, db)
	if err != nil {
		return err
	}
	ids := []string{}
	for _, slug := range []string{o.TenantSlug, o.VolumeSlug, o.PeerSlug} {
		var id string
		if db.QueryRowContext(ctx, "SELECT id::text FROM tenants WHERE slug = $1", slug).Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	if f == nil {
		f = &Filler{DB: db, S: s, Results: map[string]*TableResult{}, scopes: map[string]string{}}
	} else {
		f.S = s
		f.scopes = map[string]string{}
	}
	rep, err := BuildReport(ctx, db, s, f, ids)
	if err != nil {
		return err
	}
	jf, err := os.OpenFile(filepath.Join(o.StateDir, "coverage.json"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = jf.Close() }()
	if err := rep.WriteJSON(jf); err != nil {
		return err
	}
	mf, err := os.OpenFile(filepath.Join(o.StateDir, "coverage.md"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = mf.Close() }()
	rep.WriteMarkdown(mf)
	logf("report: %s (db %s)", filepath.Join(o.StateDir, "coverage.md"), rep.DBSize)
	return nil
}

// nonSynthetic returns the addresses whose domain is not a reserved name
// (service accounts use the reserved .invalid domain).
func nonSynthetic(emails []string) []string {
	var bad []string
	for _, e := range emails {
		at := strings.LastIndexByte(e, '@')
		if at < 0 || !IsSyntheticHost(e[at+1:]) {
			bad = append(bad, e)
		}
	}
	return bad
}

// runCatalog writes the catalog and intel tables (reserved CVE-2099-* ids).
func runCatalog(ctx context.Context, db *sql.DB, o *ProfileOptions, logf func(string, ...any)) error {
	tid, err := tenantGuard(ctx, db, o.TenantSlug)
	if err != nil {
		return err
	}
	c := &Catalog{DB: db, Now: time.Now().UTC(), TenantID: tid, Log: logf}
	start := time.Now()
	err = c.Run(ctx)
	for _, t := range catalogTables {
		if n := c.Inserted[t]; n > 0 {
			logf("catalog %-32s +%d", t, n)
		}
	}
	logf("catalog done in %s", time.Since(start).Round(time.Second))
	return err
}
