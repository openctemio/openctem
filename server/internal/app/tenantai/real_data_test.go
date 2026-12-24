package tenantai

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aibundle"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Real data for one connection (docs/specs/ai-masking-per-connection.md).

const ownURL = "https://llm.example.com/v1"

// The fake answers like the repository: only the connection in use, and a
// choice about secrets only inside a stored permission.
func (f *fakeMaskingRepo) AllowRealData(_ context.Context, id shared.ID, g tenant.AIRealDataGrant, _ *time.Time) error {
	if f.conn == nil || f.conn.Provider != g.Provider || f.conn.BaseURL != g.BaseURL {
		return tenant.ErrAIConnectionChanged
	}
	p := f.byTenant[id]
	g.Secrets = p.RealData(*f.conn).Secrets
	p.Connections = map[tenant.AIConnectionID]tenant.AIRealDataGrant{tenant.AIConnectionOwn: g}
	f.byTenant[id] = p
	return nil
}

func (f *fakeMaskingRepo) SetRealSecrets(_ context.Context, id shared.ID, c tenant.AIConnection, on bool, _ *time.Time) (bool, error) {
	p := f.byTenant[id]
	if !p.RealData(c).Allowed {
		return false, nil
	}
	g := p.Connections[c.ID]
	g.Secrets = on
	p.Connections = map[tenant.AIConnectionID]tenant.AIRealDataGrant{c.ID: g}
	f.byTenant[id] = p
	return true, nil
}

func (f *fakeMaskingRepo) StopRealData(_ context.Context, id shared.ID) error {
	p := f.byTenant[id]
	p.Connections = nil
	f.byTenant[id] = p
	return nil
}

func realDataFixture(t *testing.T, set tenant.AISettings) (*MaskingService, *fakeMaskingRepo, *fakeRepo, shared.ID, *vulnerability.Finding, *notifier) {
	t.Helper()
	s, repo, tA, _, fA, _ := maskingFixture(t)
	fA.SetDescription("Login with password=Sup3rSecret! works.")
	settings := newFakeRepo()
	set.SetOptIn(true, "admin", s.now())
	set.UpdatedAt = &savedAt
	settings.rows[tA] = set
	c := set.Connection()
	repo.conn = &c
	s.SetConnections(settings, repo)
	n := &notifier{}
	s.SetLooseningNotifier(n)
	return s, repo, settings, tA, fA, n
}

func ownModel() tenant.AISettings {
	return tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderOpenAICompatible, BaseURL: ownURL, ModelOverride: "local"}
}

// savedAt is when the settings of the fixture were saved.
var savedAt = time.Date(2026, 12, 1, 10, 0, 0, 123456000, time.UTC)

var confirmed = RealDataInput{Provider: string(tenant.LLMProviderOpenAICompatible), BaseURL: ownURL, Version: "2026-12-01T10:00:00.123456Z", UnderOurControl: true}

// prompt is what a run on conn would send about f.
func prompt(t *testing.T, s *MaskingService, tid shared.ID, f *vulnerability.Finding, conn tenant.AIConnection) string {
	t.Helper()
	in, err := s.BundleInput(context.Background(), tid, f, aipolicy.ClassInternal, conn, make([]byte, aimask.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	b, err := aibundle.NewBuilder(nil).Build(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return b.Text
}

func wantPrompt(t *testing.T, when, text string, host, secret bool) {
	t.Helper()
	if got := strings.Contains(text, "portal.example.com"); got != host {
		t.Errorf("%s: real host in the prompt = %v, want %v", when, got, host)
	}
	if got := strings.Contains(text, "Sup3rSecret!"); got != secret {
		t.Errorf("%s: secret value in the prompt = %v, want %v", when, got, secret)
	}
}

// Scenarios 1, 2, 3, 6, 12, 13, 15.
func TestRealData_TwoChoicesForTheOwnConnection(t *testing.T) {
	ctx := context.Background()
	s, _, _, tid, f, notice := realDataFixture(t, ownModel())
	own := ownModel()
	own.SetOptIn(true, "admin", s.now())
	conn, actx := own.Connection(), auditapp.AuditContext{ActorID: shared.NewID().String()}
	wantPrompt(t, "never set", prompt(t, s, tid, f, conn), false, false)

	if _, err := s.AllowRealSecrets(ctx, tid.String(), confirmed, actx); !errors.Is(err, ErrRealDataFirst) {
		t.Errorf("secrets before real data: %v, want ErrRealDataFirst", err)
	}
	wantPrompt(t, "secrets refused", prompt(t, s, tid, f, conn), false, false)

	v, err := s.AllowRealData(ctx, tid.String(), confirmed, actx)
	if err != nil || v.Connection.Version != confirmed.Version || !v.Connection.Allowed || v.Connection.Secrets || v.Connection.BaseURL != ownURL {
		t.Fatalf("allow: %+v %v", v.Connection, err)
	}
	wantPrompt(t, "real data", prompt(t, s, tid, f, conn), true, false)
	if !strings.Contains(prompt(t, s, tid, f, conn), "SECRET_1") {
		t.Error("real data: the secret has no placeholder")
	}
	for name, c := range map[string]tenant.AIConnection{"worker": tenant.AIWorkerConnection(), "platform": {ID: tenant.AIConnectionPlatform}, "unknown": {}} {
		wantPrompt(t, name, prompt(t, s, tid, f, c), false, false)
	}

	if _, err := s.AllowRealSecrets(ctx, tid.String(), confirmed, actx); err != nil {
		t.Fatal(err)
	}
	wantPrompt(t, "secrets too", prompt(t, s, tid, f, conn), true, true)
	if got, err := s.RealData(ctx, tid, conn); err != nil || !got.Allowed || !got.Secrets {
		t.Errorf("RealData = %+v %v", got, err)
	}

	// Editing the masked classes keeps both choices.
	if _, err := s.SaveMasking(ctx, tid.String(), MaskingUpdate{Terms: []string{"Falcon"}}, actx); err != nil {
		t.Fatal(err)
	}
	wantPrompt(t, "after a policy edit", prompt(t, s, tid, f, conn), true, true)

	// The preview shows real data, never a secret.
	p, err := s.PreviewMasking(ctx, PreviewInput{TenantID: tid.String(), FindingID: f.ID().String(), IsAdmin: true}, actx)
	if err != nil {
		t.Fatal(err)
	}
	wantPrompt(t, "preview", p.Text, true, false)

	if _, err := s.StopRealData(ctx, tid.String(), true, actx); err != nil {
		t.Fatal(err)
	}
	wantPrompt(t, "secrets stopped", prompt(t, s, tid, f, conn), true, false)
	if _, err := s.AllowRealSecrets(ctx, tid.String(), confirmed, actx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StopRealData(ctx, tid.String(), false, actx); err != nil {
		t.Fatal(err)
	}
	wantPrompt(t, "stopped", prompt(t, s, tid, f, conn), false, false)
	if got, _ := s.RealData(ctx, tid, conn); got.Allowed || got.Secrets {
		t.Errorf("after stopping: %+v", got)
	}
	want := []string{"settings.ai_real_data_allowed", "settings.ai_real_secrets_allowed", "settings.ai_real_secrets_allowed"}
	if strings.Join(notice.codes, " ") != strings.Join(want, " ") {
		t.Errorf("notices %v, want %v", notice.codes, want)
	}
}

// Scenarios 4, 5, 9 and the confirmation of R3.
func TestRealData_Refusals(t *testing.T) {
	hosted := tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderClaude, ModelOverride: "m"}
	left := ownModel() // an address left from before, while the platform's model is used
	left.Mode = tenant.AIModePlatform
	unconfirmed, moved, older, none := confirmed, confirmed, confirmed, confirmed
	older.Version, none.Version = "2026-12-01T09:00:00Z", ""
	unconfirmed.UnderOurControl = false
	moved.BaseURL = "https://old.example.com/v1"
	for name, c := range map[string]struct {
		set  tenant.AISettings
		in   RealDataInput
		want error
	}{
		"platform's model": {left, confirmed, ErrRealDataNotOffered},
		"hosted provider":  {hosted, RealDataInput{Provider: "claude", Version: confirmed.Version, UnderOurControl: true}, ErrRealDataNotOffered},
		"not confirmed":    {ownModel(), unconfirmed, ErrRealDataUnconfirmed},
		"another address":  {ownModel(), moved, tenant.ErrAIConnectionChanged},
		"an older version": {ownModel(), older, tenant.ErrAIConnectionChanged},
		"no version":       {ownModel(), none, tenant.ErrAIConnectionChanged},
	} {
		t.Run(name, func(t *testing.T) {
			s, repo, _, tid, _, notice := realDataFixture(t, c.set)
			_, err := s.AllowRealData(context.Background(), tid.String(), c.in, auditapp.AuditContext{ActorID: shared.NewID().String()})
			if !errors.Is(err, c.want) {
				t.Errorf("error = %v, want %v", err, c.want)
			}
			if len(repo.byTenant[tid].Connections) != 0 || len(notice.codes) != 0 {
				t.Errorf("a refused choice was stored or announced: %+v %v", repo.byTenant[tid], notice.codes)
			}
		})
	}
	// Not wired: refused, and everything stays masked.
	s, _, tA, _, _, _ := maskingFixture(t)
	if _, err := s.AllowRealData(context.Background(), tA.String(), confirmed, auditapp.AuditContext{}); !errors.Is(err, ErrRealDataUnavailable) {
		t.Errorf("without a store: %v", err)
	}
}

// Scenarios 8 and 14: built for one address, allowed for another; and an
// unreadable policy sends nothing.
func TestRealData_BoundToTheConnectionInHand(t *testing.T) {
	ctx := context.Background()
	s, repo, _, tid, f, _ := realDataFixture(t, ownModel())
	if _, err := s.AllowRealData(ctx, tid.String(), confirmed, auditapp.AuditContext{ActorID: shared.NewID().String()}); err != nil {
		t.Fatal(err)
	}
	inHand := tenant.AIConnection{ID: tenant.AIConnectionOwn, Provider: tenant.LLMProviderOpenAICompatible, BaseURL: "https://old.example.com/v1"}
	wantPrompt(t, "a request built for the old address", prompt(t, s, tid, f, inHand), false, false)

	repo.err = errors.New("database is down")
	inHand.BaseURL = ownURL
	if _, err := s.BundleInput(ctx, tid, f, aipolicy.ClassInternal, inHand, make([]byte, aimask.KeySize)); err == nil {
		t.Error("an unreadable policy still built a bundle")
	}
	if got, err := s.RealData(ctx, tid, inHand); err == nil || got.Allowed {
		t.Errorf("an unreadable policy allowed real data: %+v %v", got, err)
	}
}
