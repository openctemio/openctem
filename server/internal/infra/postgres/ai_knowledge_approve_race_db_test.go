package postgres

import (
	"context"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aiknowledge"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	kdom "github.com/openctemio/openctem/server/pkg/domain/aiknowledge"
)

// Approving a folder decides on no text, whatever is added meanwhile, so
// nobody's own version is approved with it. Requires DATABASE_URL.
func TestAIKnowledge_ApproveRacingAddDocument(t *testing.T) {
	f := newKnowledgeFixture(t)
	ctx := context.Background()
	approver := aiknowledge.Actor{TenantID: f.tA, UserID: f.approver}
	for round := range 15 {
		src := f.source(f.tA, f.authorA, "Race "+string(rune('a'+round)), kdom.VisibilityOrganization, kdom.ClassInternal)
		f.doc(f.tA, f.authorA, src.ID, "Base", "Base text for the race.", nil)
		var wg sync.WaitGroup
		var approved, added error
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			_, approved = f.svc.Approve(ctx, approver, src.ID, auditapp.AuditContext{})
		})
		wg.Go(func() {
			<-start
			_, added = f.svc.AddDocument(ctx, approver, src.ID,
				aiknowledge.AddDocumentInput{Title: "Slipped", Text: "Added during the approval."}, auditapp.AuditContext{})
		})
		close(start)
		wg.Wait()
		if approved != nil || added != nil {
			t.Fatalf("round %d: approve %v, add %v", round, approved, added)
		}
		docs, err := f.repo.ListDocuments(ctx, f.tA, src.ID)
		if err != nil || len(docs) != 2 {
			t.Fatalf("round %d: %d documents, %v", round, len(docs), err)
		}
		for _, d := range docs {
			if d.Status != kdom.DocumentPending {
				t.Fatalf("round %d: %s is %s, want pending", round, d.Title, d.Status)
			}
		}
	}
}
