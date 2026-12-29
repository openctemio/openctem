package postgres

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/aiknowledge"
	kdom "github.com/openctemio/openctem/server/pkg/domain/aiknowledge"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Somebody who only reads knowledge sees what is approved, in use and open to them.
// Nothing tells them that anything else is there: no name, number, person or team.
func TestAIKnowledge_ReadersSeeOnlyWhatIsInUse_DB(t *testing.T) {
	f := newFilesFixture(t)
	ctx := context.Background()
	member := aiknowledge.Viewer{Actor: f.actor(f.person("Member"))}
	oldText, newText := "The first patchword of this file.", "The second patchword of this file."
	file, _ := f.inUse(f.org.ID, "Patching", oldText)
	f.mustSave(f.authorA, file, 0, "Patching", newText)
	waiting := f.send(f.authorA, file, 1)
	f.create(f.authorA, f.org.ID, "Secret plan draft", "draftword")
	f.inUse(f.team.ID, "Card numbers", "teamword")
	pending := f.source(f.tA, f.authorA, "Pending folder", kdom.VisibilityOrganization, kdom.ClassInternal)
	off := f.source(f.tA, f.authorA, "Disabled folder", kdom.VisibilityOrganization, kdom.ClassInternal)
	f.inUse(off.ID, "Old rules", "offword")
	sealed := f.source(f.tA, f.authorA, "Contact numbers", kdom.VisibilityOrganization, kdom.ClassRestricted)
	numbers, sealedDoc := f.inUse(sealed.ID, "Phone list", "sealedword")
	f.exec(`UPDATE ai_knowledge_sources SET status = 'disabled' WHERE id = $1`, off.ID.String())
	f.exec(`UPDATE ai_knowledge_sources SET rejected_reason = 'was refused once' WHERE id = $1`, f.org.ID.String())

	list, err := f.svc.ListSources(ctx, member)
	require.NoError(t, err)
	require.Len(t, list, 1)
	src := list[0]
	require.Equal(t, "Runbooks", src.Name)
	require.Equal(t, []any{1, 0, int64(len(oldText))}, []any{src.Documents, src.PendingDocuments, src.Bytes})
	require.Nil(t, src.CreatedBy)
	require.Nil(t, src.DecidedBy)
	require.Empty(t, src.RejectedReason)
	require.Empty(t, src.TeamIDs)

	src, docs, err := f.svc.GetSource(ctx, member, f.org.ID)
	require.NoError(t, err)
	require.Equal(t, 1, src.Documents)
	require.Len(t, docs, 1, "the waiting version")
	require.Equal(t, kdom.DocumentApproved, docs[0].Status)
	for name, id := range map[string]shared.ID{"pending": pending.ID, "disabled": off.ID, "of a team": f.team.ID, "restricted, for everybody": sealed.ID} {
		_, _, err := f.svc.GetSource(ctx, member, id)
		require.ErrorIs(t, err, kdom.ErrSourceNotFound, name)
		_, err = f.svc.Readers(ctx, member, id)
		require.ErrorIs(t, err, kdom.ErrSourceNotFound, name)
	}
	_, docs, err = f.svc.GetSource(ctx, f.manager(f.approver), f.org.ID)
	require.NoError(t, err)
	require.Len(t, docs, 2, "who manages sees the waiting version too")
	_, err = f.svc.ReadVersion(ctx, member, file, waiting.ID)
	require.Error(t, err)
	_, err = f.svc.ReadVersion(ctx, member, numbers, sealedDoc.ID)
	require.Error(t, err)
	for _, query := range []string{"", "Phone", "sealedword"} {
		tree, err := f.svc.ListFiles(ctx, member, query)
		require.NoError(t, err)
		for _, x := range tree.Files {
			require.NotEqual(t, sealed.ID, x.SourceID, query)
		}
	}

	// Once the new version is in use, the old one is nobody's business.
	f.mustApprove(f.approver, file, waiting.ID)
	_, docs, err = f.svc.GetSource(ctx, member, f.org.ID)
	require.NoError(t, err)
	require.Len(t, docs, 1)
	require.Equal(t, waiting.ID, docs[0].ID)

	// The search of an AI application and of the assistant.
	for word, hits := range map[string]int{"second": 1, "first": 0, "draftword": 0, "teamword": 0, "offword": 0, "sealedword": 0} {
		got, err := f.svc.SearchForPerson(ctx, f.tA, member.UserID, word)
		require.NoError(t, err)
		require.Len(t, got, hits, word)
	}

	// In the team: its folder too. Who manages sees everything, as before.
	f.join(member.UserID)
	list, err = f.svc.ListSources(ctx, member)
	require.NoError(t, err)
	require.Len(t, list, 2)
	list, err = f.svc.ListSources(ctx, f.manager(f.approver))
	require.NoError(t, err)
	require.Len(t, list, 5)
	// A restricted folder that names a team is read by that team.
	f.exec(`UPDATE ai_knowledge_sources SET data_class = 'restricted' WHERE id = $1`, f.team.ID.String())
	_, _, err = f.svc.GetSource(ctx, member, f.team.ID)
	require.NoError(t, err)

	// Another organization.
	stranger := aiknowledge.Viewer{Actor: aiknowledge.Actor{TenantID: f.tB, UserID: member.UserID}}
	list, err = f.svc.ListSources(ctx, stranger)
	require.NoError(t, err)
	require.Empty(t, list)
	_, _, err = f.svc.GetSource(ctx, stranger, f.org.ID)
	require.ErrorIs(t, err, kdom.ErrSourceNotFound)
}

// The upgrade gives Members the right and tells the owners and administrators of the
// organizations where text is in use that every Member can read now, once.
func TestAIKnowledge_MembersReadUpgrade_DB(t *testing.T) {
	f := newFilesFixture(t)
	ctx := context.Background()
	f.inUse(f.org.ID, "Patching", "in use")
	f.inUse(f.team.ID, "Cards", "of a team")
	restricted := f.source(f.tA, f.authorA, "Contacts", kdom.VisibilityOrganization, kdom.ClassRestricted)
	f.inUse(restricted.ID, "Numbers", "sensitive")
	admin, outside := f.person("Admin"), f.person("Admin of the other one")
	f.exec(`UPDATE tenant_members SET tenant_id = $2 WHERE user_id = $1`, outside.String(), f.tB.String())
	for who, tenant := range map[shared.ID]shared.ID{admin: f.tA, outside: f.tB} {
		f.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, who.String(), tenant.String(), role.AdminRoleID.String())
	}
	up, down := readMigration(t, "_members_read_ai_knowledge.up.sql"), readMigration(t, "_members_read_ai_knowledge.down.sql")
	tx, err := f.db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	run := func(q string) {
		t.Helper()
		_, err := tx.ExecContext(ctx, q)
		require.NoError(t, err)
	}
	may := func() (n int) {
		t.Helper()
		require.NoError(t, tx.QueryRowContext(ctx, `SELECT count(*) FROM role_permissions WHERE permission_id = 'ai_knowledge:read' AND role_id = $1`,
			role.MemberRoleID.String()).Scan(&n))
		return n
	}
	told := func() (n int, params map[string]int) {
		t.Helper()
		var raw string
		require.NoError(t, tx.QueryRowContext(ctx, `SELECT count(*), COALESCE(min(message_params::text), '{}') FROM notifications
			WHERE message_code = 'ai_knowledge.members_read' AND tenant_id IN ($1, $2)`, f.tA.String(), f.tB.String()).Scan(&n, &raw))
		require.NoError(t, json.Unmarshal([]byte(raw), &params))
		return n, params
	}
	run(down)
	require.Zero(t, may())
	run(up)
	run(up)
	require.Equal(t, 1, may())
	n, params := told()
	require.Equal(t, 1, n, "the administrator of the organization with text in use, once")
	require.Equal(t, map[string]int{"folders": 1}, params, "not the restricted folder, nor the one of a team")
	run(down)
	run(down)
	require.Zero(t, may())
	n, _ = told()
	require.Zero(t, n)
}

func readMigration(t *testing.T, suffix string) string {
	t.Helper()
	files, err := filepath.Glob("../../../migrations/*" + suffix)
	require.NoError(t, err)
	require.Len(t, files, 1)
	b, err := os.ReadFile(files[0])
	require.NoError(t, err)
	return string(b)
}
