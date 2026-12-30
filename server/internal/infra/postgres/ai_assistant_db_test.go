package postgres

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Assistant conversations belong to one person in one tenant: another
// person of the same tenant (an administrator included) and another tenant
// get not found on every read, write and delete. Requires DATABASE_URL.
func TestAIAssistantRepository_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if err := raw.PingContext(context.Background()); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	ctx := context.Background()
	db := &DB{DB: raw}
	repo := NewAIAssistantRepository(db)
	settings := NewTenantAISettingsRepository(db)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	tenantA, tenantB := shared.NewID(), shared.NewID()
	for _, id := range []shared.ID{tenantA, tenantB} {
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, id.String(), "asst-"+id.String())
	}
	alice, bob := shared.NewID(), shared.NewID()
	for _, id := range []shared.ID{alice, bob} {
		exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'Assistant IT')`, id.String(), id.String()+"@example.com")
	}
	t.Cleanup(func() {
		for _, id := range []shared.ID{tenantA, tenantB} {
			_, _ = raw.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, id.String())
		}
		for _, id := range []shared.ID{alice, bob} {
			_, _ = raw.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id.String())
		}
	})

	now := time.Now().UTC().Truncate(time.Microsecond)
	newConv := func(tenant, user shared.ID, title string, at time.Time) *assistant.Conversation {
		t.Helper()
		c := &assistant.Conversation{ID: shared.NewID(), TenantID: tenant, UserID: user, Title: title,
			CreatedAt: at, UpdatedAt: at, ExpiresAt: at.Add(30 * 24 * time.Hour)}
		if err := repo.CreateConversation(ctx, c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	msg := func(c *assistant.Conversation, user shared.ID, content string, at time.Time) *assistant.Message {
		return &assistant.Message{ID: shared.NewID(), ConversationID: c.ID, TenantID: c.TenantID, UserID: user,
			Role: assistant.RoleUser, Content: content, Status: assistant.StatusComplete, CreatedAt: at}
	}

	aliceConv := newConv(tenantA, alice, "open criticals", now.Add(-time.Hour))

	t.Run("owner appends and reads messages", func(t *testing.T) {
		m := msg(aliceConv, alice, "how many open criticals?", now)
		m.Page = "finding " + shared.NewID().String()
		if err := repo.AppendMessage(ctx, m, now.Add(30*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		a := &assistant.Message{ID: shared.NewID(), ConversationID: aliceConv.ID, TenantID: tenantA, UserID: alice,
			Role: assistant.RoleAssistant, Content: "3", Status: assistant.StatusComplete, CreatedAt: now.Add(time.Second),
			Citations: []assistant.Citation{{Type: "finding", ID: shared.NewID().String()}},
			Steps:     []assistant.Step{{Tool: "finding_stats"}}, DataClass: aidom.DataClassRestricted}
		if err := repo.AppendMessage(ctx, a, now.Add(30*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		got, err := repo.ListMessages(ctx, tenantA, alice, aliceConv.ID, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || got[0].Content != m.Content || got[0].Page != m.Page || got[1].Page != "" || got[1].Citations[0].Type != "finding" || got[1].Steps[0].Tool != "finding_stats" {
			t.Fatalf("messages = %+v", got)
		}
		if got[0].DataClass != "" || got[1].DataClass != aidom.DataClassRestricted {
			t.Fatalf("data class: question %q, answer %q", got[0].DataClass, got[1].DataClass)
		}
		if got[0].SentPrompt != nil {
			t.Fatal("no prompt was kept")
		}
		c, err := repo.GetConversation(ctx, tenantA, alice, aliceConv.ID)
		if err != nil || !c.UpdatedAt.Equal(a.CreatedAt) {
			t.Fatalf("conversation not moved forward: %+v %v", c, err)
		}
	})

	t.Run("another person of the same tenant gets not found", func(t *testing.T) {
		if _, err := repo.GetConversation(ctx, tenantA, bob, aliceConv.ID); !errors.Is(err, assistant.ErrNotFound) {
			t.Fatalf("get = %v", err)
		}
		if err := repo.AppendMessage(ctx, msg(aliceConv, bob, "injected", now), now); !errors.Is(err, assistant.ErrNotFound) {
			t.Fatalf("append = %v", err)
		}
		if got, err := repo.ListMessages(ctx, tenantA, bob, aliceConv.ID, 10); err != nil || len(got) != 0 {
			t.Fatalf("messages = %d %v", len(got), err)
		}
		if err := repo.DeleteConversation(ctx, tenantA, bob, aliceConv.ID); !errors.Is(err, assistant.ErrNotFound) {
			t.Fatalf("delete = %v", err)
		}
		if n, err := repo.DeleteAllConversations(ctx, tenantA, bob); err != nil || n != 0 {
			t.Fatalf("delete all = %d %v", n, err)
		}
		page, err := repo.ListConversations(ctx, tenantA, bob, "", 10)
		if err != nil || len(page.Items) != 0 {
			t.Fatalf("list = %+v %v", page, err)
		}
	})

	t.Run("the same person in another tenant gets not found", func(t *testing.T) {
		if _, err := repo.GetConversation(ctx, tenantB, alice, aliceConv.ID); !errors.Is(err, assistant.ErrNotFound) {
			t.Fatalf("get = %v", err)
		}
		cross := msg(aliceConv, alice, "cross", now)
		cross.TenantID = tenantB
		if err := repo.AppendMessage(ctx, cross, now); !errors.Is(err, assistant.ErrNotFound) {
			t.Fatalf("append = %v", err)
		}
		if err := repo.DeleteConversation(ctx, tenantB, alice, aliceConv.ID); !errors.Is(err, assistant.ErrNotFound) {
			t.Fatalf("delete = %v", err)
		}
		if got, _ := repo.ListMessages(ctx, tenantB, alice, aliceConv.ID, 10); len(got) != 0 {
			t.Fatalf("messages = %d", len(got))
		}
	})

	t.Run("list pages newest first with a cursor", func(t *testing.T) {
		for i := range 5 {
			newConv(tenantA, bob, "q", now.Add(time.Duration(i)*time.Minute))
		}
		seen := map[string]bool{}
		var last time.Time
		cursor := ""
		for range 3 {
			page, err := repo.ListConversations(ctx, tenantA, bob, cursor, 2)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range page.Items {
				if seen[c.ID.String()] || c.UserID != bob || c.TenantID != tenantA {
					t.Fatalf("bad row %+v", c)
				}
				if !last.IsZero() && c.UpdatedAt.After(last) {
					t.Fatal("not newest first")
				}
				seen[c.ID.String()], last = true, c.UpdatedAt
			}
			cursor = page.Next
			if cursor == "" {
				break
			}
		}
		if len(seen) != 5 {
			t.Fatalf("paged %d of 5", len(seen))
		}
		if _, err := repo.ListConversations(ctx, tenantA, bob, "not-a-cursor", 2); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("bad cursor = %v", err)
		}
	})

	t.Run("delete all removes only the person's own", func(t *testing.T) {
		n, err := repo.DeleteAllConversations(ctx, tenantA, bob)
		if err != nil || n != 5 {
			t.Fatalf("deleted %d %v", n, err)
		}
		if _, err := repo.GetConversation(ctx, tenantA, alice, aliceConv.ID); err != nil {
			t.Fatalf("alice's conversation went too: %v", err)
		}
	})

	t.Run("settings default, save, and shorter retention applies to kept conversations", func(t *testing.T) {
		got, err := settings.GetAssistant(ctx, tenantA)
		if err != nil || got.Enabled || got.Ceiling != aidom.DataClassInternal || got.RetentionDays != assistant.DefaultRetentionDays {
			t.Fatalf("default = %+v %v", got, err)
		}
		s := assistant.DefaultSettings()
		s.Enabled, s.RetentionDays = true, 1
		if ok, err := settings.SaveAssistant(ctx, tenantA, got, s); err != nil || !ok {
			t.Fatal(err)
		}
		got, err = settings.GetAssistant(ctx, tenantA)
		if err != nil || !got.Enabled || got.RetentionDays != 1 {
			t.Fatalf("saved = %+v %v", got, err)
		}
		c, err := repo.GetConversation(ctx, tenantA, alice, aliceConv.ID)
		if err != nil || c.ExpiresAt.After(c.UpdatedAt.Add(24*time.Hour+time.Second)) {
			t.Fatalf("retention not applied: %+v %v", c, err)
		}
		// The other tenant's settings are untouched.
		other, err := settings.GetAssistant(ctx, tenantB)
		if err != nil || other.Enabled {
			t.Fatalf("tenant B = %+v %v", other, err)
		}
	})

	t.Run("sweep deletes expired conversations with their messages", func(t *testing.T) {
		old := newConv(tenantB, alice, "old", now.Add(-48*time.Hour))
		exec(`UPDATE ai_assistant_conversations SET expires_at = $2 WHERE id = $1`, old.ID.String(), now.Add(-time.Hour))
		if err := repo.AppendMessage(ctx, msg(old, alice, "x", now.Add(-47*time.Hour)), now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		n, err := repo.DeleteExpired(ctx, now, 1000)
		if err != nil || n < 1 {
			t.Fatalf("swept %d %v", n, err)
		}
		if _, err := repo.GetConversation(ctx, tenantB, alice, old.ID); !errors.Is(err, assistant.ErrNotFound) {
			t.Fatalf("expired still there: %v", err)
		}
		var left int
		if err := raw.QueryRowContext(ctx, `SELECT count(*) FROM ai_assistant_messages WHERE conversation_id = $1`, old.ID.String()).Scan(&left); err != nil || left != 0 {
			t.Fatalf("messages left %d %v", left, err)
		}
		if _, err := repo.GetConversation(ctx, tenantA, alice, aliceConv.ID); err != nil {
			t.Fatalf("a live conversation was swept: %v", err)
		}
	})

	t.Run("the database refuses a message naming another person or tenant", func(t *testing.T) {
		for _, owner := range [][2]shared.ID{{tenantA, bob}, {tenantB, alice}} {
			_, err := raw.ExecContext(ctx, `INSERT INTO ai_assistant_messages (id, conversation_id, tenant_id, user_id, role, content)
				VALUES ($1, $2, $3, $4, 'user', 'x')`, shared.NewID().String(), aliceConv.ID.String(), owner[0].String(), owner[1].String())
			if err == nil {
				t.Fatalf("message accepted for %v", owner)
			}
		}
	})

	t.Run("invalid message is refused before the database", func(t *testing.T) {
		bad := msg(aliceConv, alice, "x", now)
		bad.Role = "system"
		if err := repo.AppendMessage(ctx, bad, now); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("role = %v", err)
		}
	})
}
