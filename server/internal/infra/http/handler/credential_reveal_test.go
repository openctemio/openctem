package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth/domainverify"
	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/crypto"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/credential"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	revealTestSecret = "Reveal-Me-0nly-When-Audited!"
	revealTestExtra  = "planted-recovery-code"
)

// revealStubRepo serves one exposure event; the embedded interface panics on
// anything else, which keeps the test honest about what reveal touches.
type revealStubRepo struct {
	exposure.Repository
	ev *exposure.ExposureEvent
}

func (r *revealStubRepo) GetByID(_ context.Context, id shared.ID) (*exposure.ExposureEvent, error) {
	if r.ev == nil || r.ev.ID() != id {
		return nil, exposure.NewExposureEventNotFoundError(id.String())
	}
	return r.ev, nil
}

func (r *revealStubRepo) GetByTenantAndID(_ context.Context, tenantID, id shared.ID) (*exposure.ExposureEvent, error) {
	if r.ev == nil || r.ev.ID() != id || r.ev.TenantID() != tenantID {
		return nil, exposure.NewExposureEventNotFoundError(id.String())
	}
	return r.ev, nil
}

type failingAuditRepo struct{ *fakeAuditRepo }

func (failingAuditRepo) Create(context.Context, *auditdom.AuditLog) error {
	return errors.New("audit store down")
}

func newRevealFixture(t *testing.T) (*CredentialImportHandler, *exposure.ExposureEvent) {
	t.Helper()
	c, err := crypto.NewCipherFromHex(strings.Repeat("1f", 32))
	if err != nil {
		t.Fatal(err)
	}
	p := credential.NewSecretProtector(c, []byte("k"))
	details := map[string]any{"credential_type": "password", credential.DetailSecretValue: revealTestSecret}
	tenantID := shared.NewID()
	if err := p.Seal(tenantID, details, true); err != nil {
		t.Fatal(err)
	}
	if _, err := p.SealExtra(tenantID, details, map[string]any{"recovery": revealTestExtra}, true); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ev := exposure.Reconstitute(shared.NewID(), tenantID, nil,
		exposure.EventTypeCredentialLeaked, exposure.SeverityHigh, exposure.StateActive,
		"alice@corp.test", "", details, "fp", "data_breach", now, now, nil, nil, "", now, now)
	svc := integration.NewCredentialImportService(&revealStubRepo{ev: ev}, nil, logger.NewNop())
	svc.SetSecretProtector(p)
	h := NewCredentialImportHandler(svc, nil, logger.NewNop())
	h.SetRevealLimit(domainverify.NewWindowLimiter(integration.MaxRevealsPerPerson, integration.RevealWindow),
		domainverify.NewWindowLimiter(1, integration.RevealWindow), nil)
	return h, ev
}

const revealUser = "7c1d0a52-0b1f-4a7e-9a55-0d6a3f1b2c33"

func doReveal(h *CredentialImportHandler, tenantID, id string) *httptest.ResponseRecorder {
	return doRevealAs(h, tenantID, id, revealUser, "")
}

func doRevealAs(h *CredentialImportHandler, tenantID, id, user, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/credentials/"+id+"/reveal", strings.NewReader(body))
	req.SetPathValue("id", id)
	ctx := context.WithValue(req.Context(), middleware.TenantIDKey, tenantID)
	req = req.WithContext(context.WithValue(ctx, middleware.UserIDKey, user))
	rec := httptest.NewRecorder()
	h.RevealSecret(rec, req)
	return rec
}

type fakeRevealNotifier struct{ told []string }

func (f *fakeRevealNotifier) NotifyAdminsAuditMsg(_ context.Context, _ shared.ID, m *notificationdom.Message, title, body string) {
	raw, _ := json.Marshal(m)
	f.told = append(f.told, title+" "+body+" "+string(raw))
}

// A person can show 20 values in ten minutes. The 21st is refused, the
// administrators are told once, and another person is not held up.
func TestRevealSecret_LimitPerPerson(t *testing.T) {
	h, ev := newRevealFixture(t)
	repo, notifier := &fakeAuditRepo{}, &fakeRevealNotifier{}
	h.SetAuditService(auditapp.NewAuditService(repo, logger.NewNop()))
	h.SetRevealLimit(domainverify.NewWindowLimiter(integration.MaxRevealsPerPerson, integration.RevealWindow),
		domainverify.NewWindowLimiter(1, integration.RevealWindow), notifier)
	tenantID, id := ev.TenantID().String(), ev.ID().String()
	for i := range integration.MaxRevealsPerPerson {
		if rec := doReveal(h, tenantID, id); rec.Code != http.StatusOK {
			t.Fatalf("reveal %d: %d %s", i+1, rec.Code, rec.Body.String())
		}
	}
	for range 3 {
		rec := doReveal(h, tenantID, id)
		if rec.Code != http.StatusTooManyRequests || strings.Contains(rec.Body.String(), revealTestSecret) {
			t.Fatalf("over the limit: %d %s", rec.Code, rec.Body.String())
		}
	}
	if len(notifier.told) != 1 {
		t.Fatalf("administrators told %d times, want once", len(notifier.told))
	}
	for _, private := range []string{revealTestSecret, "alice@corp.test"} {
		if strings.Contains(notifier.told[0], private) {
			t.Fatalf("the message holds %q", private)
		}
	}
	if n := len(repo.logs); n != integration.MaxRevealsPerPerson+1 {
		t.Fatalf("audit events = %d, want one per reveal and one for the limit", n)
	}
	if rec := doRevealAs(h, tenantID, id, shared.NewID().String(), ""); rec.Code != http.StatusOK {
		t.Fatalf("another person: %d", rec.Code)
	}
}

func TestRevealSecret_FailsClosedWithoutPersonOrLimit(t *testing.T) {
	h, ev := newRevealFixture(t)
	h.SetAuditService(auditapp.NewAuditService(&fakeAuditRepo{}, logger.NewNop()))
	if rec := doRevealAs(h, ev.TenantID().String(), ev.ID().String(), "", ""); rec.Code != http.StatusForbidden {
		t.Errorf("no person: %d", rec.Code)
	}
	h.SetRevealLimit(nil, nil, nil)
	if rec := doReveal(h, ev.TenantID().String(), ev.ID().String()); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("no limit: %d", rec.Code)
	}
}

// An extra field is opened by its name, one at a time, and the audit log says
// which one, never its value.
func TestRevealSecret_OneExtraField(t *testing.T) {
	h, ev := newRevealFixture(t)
	repo := &fakeAuditRepo{}
	h.SetAuditService(auditapp.NewAuditService(repo, logger.NewNop()))
	tenantID, id := ev.TenantID().String(), ev.ID().String()
	rec := doRevealAs(h, tenantID, id, revealUser, `{"field":"recovery"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), revealTestExtra) || strings.Contains(rec.Body.String(), revealTestSecret) {
		t.Fatalf("field: %d %s", rec.Code, rec.Body.String())
	}
	if raw, _ := json.Marshal(repo.logs[0].Metadata()); !strings.Contains(string(raw), "recovery") || strings.Contains(string(raw), revealTestExtra) {
		t.Fatalf("audit metadata = %s", raw)
	}
	for body, want := range map[string]int{`{"field":"nothing"}`: http.StatusNotFound, `{"field":`: http.StatusBadRequest} {
		if rec := doRevealAs(h, tenantID, id, revealUser, body); rec.Code != want {
			t.Errorf("%s = %d, want %d", body, rec.Code, want)
		}
	}
}

func TestRevealSecret_ReturnsSecretAndWritesAudit(t *testing.T) {
	h, ev := newRevealFixture(t)
	repo := &fakeAuditRepo{}
	h.SetAuditService(auditapp.NewAuditService(repo, logger.NewNop()))

	rec := doReveal(h, ev.TenantID().String(), ev.ID().String())
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var body RevealCredentialResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.SecretValue != revealTestSecret {
		t.Fatalf("body %s err %v", rec.Body.String(), err)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("a revealed secret must not be cacheable")
	}
	if len(repo.logs) != 1 {
		t.Fatalf("expected one audit event, got %d", len(repo.logs))
	}
	got := repo.logs[0]
	if got.Action() != auditdom.ActionCredentialRevealed || got.ResourceType() != auditdom.ResourceTypeCredential ||
		got.ResourceID() != ev.ID().String() {
		t.Fatalf("audit event = %s %s %s", got.Action(), got.ResourceType(), got.ResourceID())
	}
	if strings.Contains(got.Message(), revealTestSecret) {
		t.Fatal("the audit event must not contain the secret")
	}
}

func TestRevealSecret_FailsClosedWithoutAudit(t *testing.T) {
	h, ev := newRevealFixture(t)
	for name, configure := range map[string]func(){
		"no audit service": func() {},
		"audit write failed": func() {
			h.SetAuditService(auditapp.NewAuditService(failingAuditRepo{&fakeAuditRepo{}}, logger.NewNop()))
		},
	} {
		h.audit = nil
		configure()
		rec := doReveal(h, ev.TenantID().String(), ev.ID().String())
		if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), revealTestSecret) {
			t.Errorf("%s: status %d body %s", name, rec.Code, rec.Body.String())
		}
	}
}

func TestRevealSecret_OtherTenantGets404(t *testing.T) {
	h, ev := newRevealFixture(t)
	h.SetAuditService(auditapp.NewAuditService(&fakeAuditRepo{}, logger.NewNop()))
	rec := doReveal(h, shared.NewID().String(), ev.ID().String())
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), revealTestSecret) {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
}

func TestExposureResponse_NeverCarriesTheSecret(t *testing.T) {
	_, sealed := newRevealFixture(t)
	now := time.Now().UTC()
	legacy := exposure.Reconstitute(shared.NewID(), shared.NewID(), nil,
		exposure.EventTypeCredentialLeaked, exposure.SeverityHigh, exposure.StateActive,
		"bob@corp.test", "", map[string]any{"credential_type": "password", credential.DetailSecretValue: revealTestSecret},
		"fp2", "data_breach", now, now, nil, nil, "", now, now)
	for _, ev := range []*exposure.ExposureEvent{sealed, legacy} {
		raw, _ := json.Marshal(toExposureResponse(ev))
		s := string(raw)
		if strings.Contains(s, revealTestSecret) || strings.Contains(s, credential.DetailSecretCiphertext) {
			t.Fatalf("exposure response leaks the secret: %s", s)
		}
		if !strings.Contains(s, `"secret_masked":"********"`) {
			t.Fatalf("exposure response should carry the mask: %s", s)
		}
	}
}

func TestExposureResponse_MasksToolReportedSecretKeys(t *testing.T) {
	now := time.Now().UTC()
	ev := exposure.Reconstitute(shared.NewID(), shared.NewID(), nil,
		exposure.EventTypeCredentialLeaked, exposure.SeverityHigh, exposure.StateActive,
		"scan finding", "", map[string]any{"password": "hunter2-raw", "nested": map[string]any{"token": "tok-raw"}, "host": "h"},
		"fp3", "scanner", now, now, nil, nil, "", now, now)
	raw, _ := json.Marshal(toExposureResponse(ev))
	s := string(raw)
	if strings.Contains(s, "hunter2-raw") || strings.Contains(s, "tok-raw") {
		t.Fatalf("exposure response leaks a details secret: %s", s)
	}
	if !strings.Contains(s, `"password":"********"`) || !strings.Contains(s, `"host":"h"`) {
		t.Fatalf("unexpected details: %s", s)
	}
}
