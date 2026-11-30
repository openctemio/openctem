package postgres

import (
	"context"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aiknowledge"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	kdom "github.com/openctemio/openctem/server/pkg/domain/aiknowledge"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The four-eyes rule holds when a version is added while an approval runs:
// an approval decides only the versions its approver was shown, so a version
// that appeared in between (the approver's own included) stays pending.
// Requires DATABASE_URL.
func TestAIKnowledge_ApproveDecidesOnlyWhatTheApproverSaw(t *testing.T) {
	f := newKnowledgeFixture(t)
	ctx := context.Background()
	src := f.source(f.tA, f.authorA, "Race runbooks", kdom.VisibilityOrganization, kdom.ClassInternal)
	seen := f.doc(f.tA, f.authorA, src.ID, "Seen", "The seen runbook text.", nil)

	// The approver read the source (one pending version, by someone else)...
	// ...then adds a version of their own before the decision lands.
	own := f.doc(f.tA, f.approver, src.ID, "Mine", "A page the approver slipped in.", nil)

	err := f.repo.Decide(ctx, f.tA, src.ID, []kdom.SourceStatus{kdom.SourcePending}, kdom.SourceApproved,
		f.approver, false, "", false, []shared.ID{seen.ID})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	got := func(id shared.ID) kdom.DocumentStatus {
		d, err := f.repo.GetDocument(ctx, f.tA, id)
		if err != nil {
			t.Fatal(err)
		}
		return d.Status
	}
	if got(seen.ID) != kdom.DocumentApproved {
		t.Fatalf("the version the approver saw is %s, want approved", got(seen.ID))
	}
	if got(own.ID) != kdom.DocumentPending {
		t.Fatalf("a version added after the read is %s, want pending", got(own.ID))
	}
	// And the approver still cannot approve their own version afterwards.
	if _, err := f.svc.Approve(ctx, aiknowledge.Actor{TenantID: f.tA, UserID: f.approver}, src.ID, false, auditapp.AuditContext{}); err == nil {
		t.Fatal("the approver approved their own pending version")
	}
}

// Parallel: an approval and the approver adding a version at the same time
// never leaves a version approved by the person who wrote it.
func TestAIKnowledge_ApproveRacingAddDocument(t *testing.T) {
	f := newKnowledgeFixture(t)
	ctx := context.Background()
	for round := 0; round < 15; round++ {
		src := f.source(f.tA, f.authorA, "Race "+string(rune('a'+round)), kdom.VisibilityOrganization, kdom.ClassInternal)
		f.doc(f.tA, f.authorA, src.ID, "Base", "Base text for the race.", nil)
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, _ = f.svc.Approve(ctx, aiknowledge.Actor{TenantID: f.tA, UserID: f.approver}, src.ID, false, auditapp.AuditContext{})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, _ = f.svc.AddDocument(ctx, aiknowledge.Actor{TenantID: f.tA, UserID: f.approver}, src.ID,
				aiknowledge.AddDocumentInput{Title: "Slipped", Text: "Added during the approval."}, auditapp.AuditContext{})
		}()
		close(start)
		wg.Wait()
		var n int
		if err := f.db.QueryRowContext(ctx, `SELECT count(*) FROM ai_knowledge_documents
			WHERE tenant_id = $1 AND source_id = $2 AND status = 'approved' AND created_by = $3 AND decided_by = $3`,
			f.tA.String(), src.ID.String(), f.approver.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("round %d: %d version(s) approved by the person who wrote them", round, n)
		}
	}
}
