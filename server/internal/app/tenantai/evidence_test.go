package tenantai

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aibundle"
	"github.com/openctemio/openctem/server/internal/app/aievidence"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The switch for what scanners recorded (docs/specs/ai-evidence.md).

func (f *fakeMaskingRepo) AllowEvidence(_ context.Context, id shared.ID, c tenant.AIConnectionID, g tenant.AIEvidenceGrant, _ *time.Time) error {
	if f.conn == nil || f.conn.ID != c || f.conn.Provider != g.Provider || f.conn.BaseURL != g.BaseURL {
		return tenant.ErrAIConnectionChanged
	}
	p := f.byTenant[id]
	p.Evidence = map[tenant.AIConnectionID]tenant.AIEvidenceGrant{c: g}
	f.byTenant[id] = p
	return nil
}

func (f *fakeMaskingRepo) StopEvidence(_ context.Context, id shared.ID) (map[tenant.AIConnectionID]tenant.AIEvidenceGrant, error) {
	p := f.byTenant[id]
	was := p.Evidence
	p.Evidence = nil
	f.byTenant[id] = p
	return was, nil
}

type storedEvidence struct{ err error }

func (s storedEvidence) ForAI(_ context.Context, _ shared.ID, ids []shared.ID) (map[shared.ID]evidencedom.ForAI, error) {
	out := map[shared.ID]evidencedom.ForAI{}
	for _, id := range ids {
		out[id] = evidencedom.ForAI{Output: "RECORDED by the tool on portal.example.com, password=Sup3rSecret!"}
	}
	return out, s.err
}

func (s storedEvidence) CountForAI(context.Context, shared.ID, shared.ID) (int, error) {
	return 1, s.err
}

// evidenceOf is the evidence service where no file holds a leaked secret.
func evidenceOf(repo *fakeMaskingRepo) *aievidence.Service {
	e := aievidence.NewService(storedEvidence{}, repo)
	e.SetSecretPlaces(codeviewtest.Places{})
	return e
}

var ownEvidence = EvidenceInput{Connection: string(tenant.AIConnectionOwn), Provider: string(tenant.LLMProviderOpenAICompatible), BaseURL: ownURL, Version: confirmed.Version}

func evidencePrompt(t *testing.T, s *MaskingService, tid shared.ID, f *vulnerability.Finding, conn tenant.AIConnection, class aipolicy.Class) string {
	t.Helper()
	in, err := s.BundleInput(context.Background(), tid, f, class, conn, make([]byte, aimask.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	b, err := aibundle.NewBuilder(nil).Build(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return b.Text
}

func TestEvidence_SwitchOfOneConnection(t *testing.T) {
	ctx := context.Background()
	s, repo, _, tid, f, notice := realDataFixture(t, ownModel())
	s.SetEvidence(evidenceOf(repo), repo)
	conn, actx := *repo.conn, auditapp.AuditContext{ActorID: shared.NewID().String()}
	want := func(when string, c tenant.AIConnection, class aipolicy.Class, sent bool) {
		t.Helper()
		if got := strings.Contains(evidencePrompt(t, s, tid, f, c, class), "RECORDED"); got != sent {
			t.Errorf("%s: evidence in the prompt = %v, want %v", when, got, sent)
		}
	}
	want("never set", conn, aipolicy.ClassRestricted, false)
	v, err := s.GetMasking(ctx, tid.String())
	if err != nil || !v.Connection.MayHaveEvidence || v.Connection.Evidence != nil {
		t.Fatalf("view: %+v %v", v.Connection, err)
	}

	// Real data and secret values do not turn it on.
	if _, err := s.AllowRealData(ctx, tid.String(), confirmed, actx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AllowRealSecrets(ctx, tid.String(), confirmed, actx); err != nil {
		t.Fatal(err)
	}
	want("real data only", conn, aipolicy.ClassRestricted, false)

	other := ownEvidence
	other.BaseURL = "https://other.example.com/v1"
	if _, err := s.AllowEvidence(ctx, tid.String(), other, actx); !errors.Is(err, tenant.ErrAIConnectionChanged) {
		t.Errorf("another address: %v", err)
	}
	// The sign-in, the extra headers and the authority are in the version only.
	for _, version := range []string{"", "2026-12-01T09:00:00Z"} {
		older := ownEvidence
		older.Version = version
		if _, err := s.AllowEvidence(ctx, tid.String(), older, actx); !errors.Is(err, tenant.ErrAIConnectionChanged) {
			t.Errorf("version %q: %v", version, err)
		}
	}
	want("refused", conn, aipolicy.ClassRestricted, false)

	v, err = s.AllowEvidence(ctx, tid.String(), ownEvidence, actx)
	if err != nil || v.Connection.Evidence == nil || v.Connection.Evidence.UpdatedBy != actx.ActorID {
		t.Fatalf("allow: %+v %v", v.Connection, err)
	}
	if !slices.Contains(notice.codes, "settings.ai_evidence_allowed") {
		t.Errorf("administrators are not told: %v", notice.codes)
	}
	want("on", conn, aipolicy.ClassRestricted, true)
	want("class internal", conn, aipolicy.ClassInternal, false)
	want("a worker", tenant.AIWorkerConnection(), aipolicy.ClassRestricted, false)
	want("the platform", tenant.AIConnection{ID: tenant.AIConnectionPlatform}, aipolicy.ClassRestricted, false)
	another := conn
	another.Model = "another-model"
	want("another model at the address", another, aipolicy.ClassRestricted, false)
	// Login data stays out of the evidence although this connection gets secrets.
	in, err := s.BundleInput(ctx, tid, f, aipolicy.ClassRestricted, conn, make([]byte, aimask.KeySize))
	if err != nil || in.Evidence == nil {
		t.Fatalf("no evidence in the input: %v", err)
	}
	for _, p := range in.Evidence.Parts {
		if strings.Contains(p.Text, "Sup3rSecret!") {
			t.Errorf("%s holds the password", p.Field)
		}
	}

	// Editing the masked classes keeps it; turning it off counts at once.
	if _, err := s.SaveMasking(ctx, tid.String(), MaskingUpdate{Off: []string{"ips"}}, actx); err != nil {
		t.Fatal(err)
	}
	want("after a policy edit", conn, aipolicy.ClassRestricted, true)
	if v, err = s.StopEvidence(ctx, tid.String(), actx); err != nil || v.Connection.Evidence != nil {
		t.Fatalf("stop: %+v %v", v.Connection, err)
	}
	want("off", conn, aipolicy.ClassRestricted, false)
	if !repo.byTenant[tid].RealData(conn).Allowed {
		t.Error("turning evidence off ended the permission for real data")
	}
}

// Evidence that cannot be read stops the run; it is not left out silently.
func TestEvidence_ReadErrorStopsTheRun(t *testing.T) {
	s, repo, _, tid, f, _ := realDataFixture(t, ownModel())
	s.SetEvidence(aievidence.NewService(storedEvidence{err: errors.New("down")}, repo), repo)
	if _, err := s.AllowEvidence(context.Background(), tid.String(), ownEvidence, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BundleInput(context.Background(), tid, f, aipolicy.ClassRestricted, *repo.conn, make([]byte, aimask.KeySize)); err == nil {
		t.Error("the question was built without the evidence")
	}
}

func TestEvidence_NotOffered(t *testing.T) {
	s, _, _, tid, _, _ := realDataFixture(t, ownModel())
	if _, err := s.AllowEvidence(context.Background(), tid.String(), ownEvidence, auditapp.AuditContext{}); !errors.Is(err, ErrEvidenceUnavailable) {
		t.Errorf("not wired: %v", err)
	}
	s, repo, settings, tid, _, _ := realDataFixture(t, ownModel())
	s.SetEvidence(evidenceOf(repo), repo)
	set := settings.rows[tid]
	set.Provider = ""
	settings.rows[tid] = set
	if _, err := s.AllowEvidence(context.Background(), tid.String(), ownEvidence, auditapp.AuditContext{}); !errors.Is(err, ErrEvidenceNotOffered) {
		t.Errorf("no provider: %v", err)
	}
}

// auditRows keeps the entries that were written.
type auditRows struct {
	audit.Repository
	rows []*audit.AuditLog
}

func (a *auditRows) Create(_ context.Context, l *audit.AuditLog) error {
	a.rows = append(a.rows, l)
	return nil
}

func (*auditRows) ChainsInDatabase() bool { return true }

// allowedMeanwhile: what a read shows is older than what is stored.
type allowedMeanwhile struct{ *fakeMaskingRepo }

func (allowedMeanwhile) GetMasking(context.Context, shared.ID) (tenant.AIMaskingPolicy, error) {
	return tenant.AIMaskingPolicy{}, nil
}

// Another administrator turned it on a moment before: it ends, and the audit log
// says so.
func TestEvidence_StopIsAuditedByWhatItRemoved(t *testing.T) {
	s, repo, _, tid, _, _ := realDataFixture(t, ownModel())
	rows := &auditRows{}
	s.audit = auditapp.NewAuditService(rows, logger.NewNop())
	s.repo = allowedMeanwhile{repo}
	s.SetEvidence(nil, repo)
	c := *repo.conn
	repo.byTenant[tid] = tenant.AIMaskingPolicy{Evidence: map[tenant.AIConnectionID]tenant.AIEvidenceGrant{c.ID: {Provider: c.Provider, BaseURL: c.BaseURL}}}
	for range 2 { // the second one ends nothing
		if _, err := s.StopEvidence(t.Context(), tid.String(), auditapp.AuditContext{ActorID: shared.NewID().String()}); err != nil {
			t.Fatal(err)
		}
	}
	if len(rows.rows) != 1 || rows.rows[0].Action() != audit.ActionAIEvidenceStopped {
		t.Fatalf("%d audit entries", len(rows.rows))
	}
}

type countedSource struct{ reads int }

func (c *countedSource) ForFinding(context.Context, *vulnerability.Finding, tenant.AIConnection, aipolicy.Class, []string) (aievidence.Evidence, error) {
	c.reads++
	return aievidence.Evidence{Parts: []aievidence.Part{{Field: aipolicy.FieldFindingOutput, Text: "x"}}}, nil
}

func (c *countedSource) CountRecorded(context.Context, *vulnerability.Finding) (int, error) {
	c.reads++
	return 4, nil
}

// The masker and the names of the asset need nothing of what was recorded.
func TestMaskerInput_ReadsNoRecords(t *testing.T) {
	s, repo, _, tid, f, _ := realDataFixture(t, ownModel())
	c := &countedSource{}
	s.SetEvidence(c, repo)
	in, err := s.MaskerInput(t.Context(), tid, f, aipolicy.ClassRestricted, *repo.conn, make([]byte, aimask.KeySize))
	if err != nil || in.Evidence != nil {
		t.Fatalf("%+v %v", in.Evidence, err)
	}
	if _, err := s.AssetNames(t.Context(), tid, f); err != nil {
		t.Fatal(err)
	}
	if c.reads != 0 {
		t.Errorf("%d reads", c.reads)
	}
	if in, err = s.BundleInput(t.Context(), tid, f, aipolicy.ClassRestricted, *repo.conn, make([]byte, aimask.KeySize)); err != nil || in.Evidence == nil || c.reads != 1 {
		t.Errorf("with evidence: %+v, %d reads, %v", in.Evidence, c.reads, err)
	}
}
