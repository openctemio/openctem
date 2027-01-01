package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Administrators are told 30 and 7 days before a letter ends, once each, with
// the number of entries that stop. Requires DATABASE_URL.
func TestAuthorizationLetterExpiryNotice(t *testing.T) {
	db, pdb := openBatchDedupDB(t)
	ctx := context.Background()
	tenant := seedBatchTenant(t, db)
	other := seedBatchTenant(t, db)
	letters := NewAuthorizationLetterRepository(pdb)
	targets := NewScopeTargetRepository(pdb)
	now := time.Now().UTC().Truncate(time.Microsecond)
	day := 24 * time.Hour
	user := shared.NewID()

	letter := func(tid shared.ID, title string, until time.Time) *scope.Letter {
		l := &scope.Letter{ID: shared.NewID(), TenantID: tid, Title: title, ValidFrom: now.Add(-time.Hour), ValidUntil: until,
			AttachmentID: shared.NewID(), FileSHA256: strings.Repeat("ab", 32), UploadedBy: &user, CreatedAt: now}
		if err := letters.Create(ctx, l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	soon := letter(tenant, "soon", now.Add(20*day))
	letter(tenant, "far", now.Add(90*day))
	revoked := letter(tenant, "revoked", now.Add(3*day))
	if err := letters.Revoke(ctx, tenant, revoked.ID, user, now); err != nil {
		t.Fatal(err)
	}
	letter(other, "theirs", now.Add(2*day))

	e, err := scope.NewEntry(tenant, scope.TargetTypeDomain, "client.example", "", user.String(), scope.EntryOptions{MaxTier: scope.TierActive})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SetAuthorization(scope.AuthLetter, &soon.ID); err != nil {
		t.Fatal(err)
	}
	if err := targets.Create(ctx, e); err != nil {
		t.Fatal(err)
	}

	counts, err := letters.CountEntriesByLetter(ctx, tenant)
	if err != nil || counts[soon.ID] != 1 || len(counts) != 1 {
		t.Fatalf("counts: %v %v", counts, err)
	}
	// SECURITY: counts stay inside the tenant.
	if c, err := letters.CountEntriesByLetter(ctx, other); err != nil || len(c) != 0 {
		t.Fatalf("another tenant: %v %v", c, err)
	}

	type note struct {
		tenant shared.ID
		letter string
		days   any
		count  any
	}
	var got []note
	svc := scopeapp.NewLetterService(letters, nil, func(_ context.Context, tid shared.ID, _, _ string, m *notificationdom.Message) {
		// The sweep spans tenants; other tests' letters are not ours.
		if tid.Equals(tenant) || tid.Equals(other) {
			got = append(got, note{tid, m.Params["letter"].(string), m.Params["days"], m.Params["count"]})
		}
	})
	sweep := func(at time.Time) []note {
		got = nil
		if _, err := svc.NotifyExpiring(ctx, at, 10000); err != nil {
			t.Fatal(err)
		}
		return got
	}

	first := sweep(now)
	if len(first) != 2 {
		t.Fatalf("first sweep: %+v", first)
	}
	for _, n := range first {
		switch n.letter {
		case "soon":
			if !n.tenant.Equals(tenant) || n.days != 20 || n.count != 1 {
				t.Fatalf("soon: %+v", n)
			}
		case "theirs":
			if !n.tenant.Equals(other) || n.count != 0 {
				t.Fatalf("theirs: %+v", n)
			}
		default:
			t.Fatalf("unexpected notice: %+v", n)
		}
	}
	if again := sweep(now); len(again) != 0 {
		t.Fatalf("each notice once: %+v", again)
	}
	// Seven days before the end of "soon": its second notice, once.
	later := sweep(now.Add(14 * day))
	if len(later) != 1 || later[0].letter != "soon" || later[0].days != 6 {
		t.Fatalf("second notice: %+v", later)
	}
	if again := sweep(now.Add(15 * day)); len(again) != 0 {
		t.Fatalf("no third notice: %+v", again)
	}
}
