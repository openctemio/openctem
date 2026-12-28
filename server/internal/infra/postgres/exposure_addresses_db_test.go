package postgres

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// A row an earlier release wrote: every read names public addresses only, a
// search does not find it by a private one, and saving it changes nothing it
// did not mean to change.
func TestExposureRepository_StoredTakeoverAddresses_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	r := NewExposureRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	id := shared.NewID()
	const text = "a.example.com was dangling (pointing at old.example.net) and now answers from 10.1.2.3, 203.0.113.9, which is not the organization's."
	if _, err := db.ExecContext(ctx, `INSERT INTO exposure_events (id, tenant_id, event_type, title, fingerprint, source, severity, state, details, description)
		VALUES ($1, $2, 'subdomain_takeover', 'Subdomain takeover: a.example.com', $3, 'easm_dns', 'high', 'active', '{"domain":"a.example.com","ip_addresses":["10.1.2.3","203.0.113.9"]}', $4)`,
		id.String(), tenant.String(), "addr-"+id.String(), text); err != nil {
		t.Fatal(err)
	}
	clean := func(what string, e *exposure.ExposureEvent) {
		t.Helper()
		got, _ := e.Details()["ip_addresses"].([]any)
		if strings.Contains(e.Description(), "10.1.2.3") || !strings.Contains(e.Description(), "203.0.113.9 and a private address") || len(got) != 1 {
			t.Errorf("%s: %q %v", what, e.Description(), e.Details())
		}
	}
	one, err := r.GetByTenantAndID(ctx, tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	clean("detail", one)

	list := func(search string) []*exposure.ExposureEvent {
		t.Helper()
		tid := tenant.String()
		f := exposure.Filter{TenantID: &tid}
		if search != "" {
			f.Search = &search
		}
		res, err := r.List(ctx, f, exposure.NewListOptions(), pagination.New(1, 10))
		if err != nil {
			t.Fatal(err)
		}
		return res.Data
	}
	all := list("")
	if len(all) != 1 {
		t.Fatalf("%d rows", len(all))
	}
	clean("list", all[0])
	for search, want := range map[string]int{"10.1.2.3": 0, "10.1": 0, "10.1.2.3, 203": 0, "old.example.net": 1, "a.example.com": 1, "which is not": 1} {
		if n := len(list(search)); n != want {
			t.Errorf("search %q found %d rows, want %d", search, n, want)
		}
	}

	stored := func() (details, description, seen string) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT details::text, description, last_seen_at::text FROM exposure_events WHERE id = $1`, id.String()).Scan(&details, &description, &seen); err != nil {
			t.Fatal(err)
		}
		return details, description, seen
	}
	// Both ways a row is saved: by a person's change and by a scan result.
	for _, save := range []struct {
		name   string
		update func(context.Context, *exposure.ExposureEvent) error
	}{
		{"exposure", r.Update},
		{"scan result", NewAnnouncingExposureRepository(&DB{DB: db}, NewEASMAlerter(&DB{DB: db})).Update},
	} {
		detailsBefore, _, seenBefore := stored()
		one.MarkSeen()
		if err := save.update(ctx, one); err != nil {
			t.Fatalf("%s: %v", save.name, err)
		}
		details, description, seen := stored()
		if seen == seenBefore {
			t.Errorf("%s: the row was not saved", save.name)
		}
		if details != detailsBefore || !strings.Contains(details, "10.1.2.3") || description != text {
			t.Errorf("%s: saving rewrote the row: %s %q", save.name, details, description)
		}
	}
}

// Every reader of an exposure's text goes through the entity, which names
// public addresses only. The stored values are for saving a row, and a query
// that touches both the table and one of the two columns is listed here with
// the reason it shows neither.
func TestExposureTextIsReadThroughTheEntity(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	queries := map[string]string{
		"internal/infra/postgres/exposure_repository.go":        "loads and saves the entity",
		"internal/infra/postgres/exposure_items_repository.go":  "loads the entity",
		"internal/infra/postgres/asset_merge_exposures.go":      "computes a fingerprint",
		"internal/infra/postgres/easm_exposure_hygiene.go":      "reads the domain",
		"internal/infra/postgres/info_reclassify_repository.go": "writes exposures",
		"internal/infra/postgres/domain_expiry_repository.go":   "reads the domain",
		"internal/infra/postgres/easm_dns_repository.go":        "reads the domain, the target and certificate facts",
		// Key maintenance of leaked credentials: rows with a sealed secret only.
		"internal/app/rekey/rekey.go":                             "reads the sealed secret",
		"internal/infra/postgres/credential_fingerprint_rekey.go": "writes the secret's fingerprint",
		"internal/infra/postgres/credential_secret_backfill.go":   "seals the secret",
		"internal/infra/postgres/leaked_clear_fields.go":          "counts and encrypts readable extra fields",
		"cmd/encrypt-credentials/main.go":                         "counts unsealed secrets",
	}
	stored := regexp.MustCompile(`\.Stored(Details|Description)\(`)
	column := regexp.MustCompile(`\b(description|details)\b`)
	var seen []string
	for _, dir := range []string{"internal", "pkg", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p) //nolint:gosec // the repository's own sources
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if stored.Match(b) && rel != "internal/infra/postgres/exposure_repository.go" {
				t.Errorf("%s uses the stored text of an exposure; use Details and Description", rel)
			}
			for _, q := range regexp.MustCompile("(?s)`[^`]*`").FindAllString(string(b), -1) {
				if strings.Contains(q, "exposure_events") && column.MatchString(q) && !slices.Contains(seen, rel) {
					seen = append(seen, rel)
					if queries[rel] == "" {
						t.Errorf("%s reads the text of exposures in SQL: load the entity, or list it here with the reason", rel)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) < 3 {
		t.Fatalf("the scan found only %v: it no longer looks at the queries", seen)
	}
}
