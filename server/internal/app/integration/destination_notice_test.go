package integration

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/notifier"
	"github.com/openctemio/openctem/server/pkg/crypto"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type destCall struct {
	tenant                            shared.ID
	actor, change, id, name, provider string
	host                              string
}

type destRecorder struct{ calls []destCall }

func (r *destRecorder) NotifyIntegrationDestination(_ context.Context, tenantID shared.ID, actorID, change, id, name, provider, host string) {
	r.calls = append(r.calls, destCall{tenantID, actorID, change, id, name, provider, host})
}

type destRepo struct {
	integrationdom.Repository
	byID    map[shared.ID]*integrationdom.Integration
	updates int
}

func (r *destRepo) GetByID(_ context.Context, id shared.ID) (*integrationdom.Integration, error) {
	if i, ok := r.byID[id]; ok {
		return i, nil
	}
	return nil, integrationdom.ErrIntegrationNotFound
}
func (r *destRepo) GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*integrationdom.Integration, error) {
	i, err := r.GetByID(ctx, id)
	if err != nil || i.TenantID() != tenantID {
		return nil, integrationdom.ErrIntegrationNotFound
	}
	return i, nil
}
func (r *destRepo) GetByTenantAndName(context.Context, shared.ID, string) (*integrationdom.Integration, error) {
	return nil, integrationdom.ErrIntegrationNotFound
}
func (r *destRepo) Create(_ context.Context, i *integrationdom.Integration) error {
	r.byID[i.ID()] = i
	return nil
}
func (r *destRepo) Update(context.Context, *integrationdom.Integration) error {
	r.updates++
	return nil
}

type refusingFactory struct{}

func (refusingFactory) CreateClient(notifier.Config) (notifier.Client, error) {
	return nil, fmt.Errorf("no client in this test")
}

type destFixture struct {
	t    *testing.T
	svc  *IntegrationService
	repo *destRepo
	rec  *destRecorder
	logs *bytes.Buffer
}

func newDestFixture(t *testing.T) *destFixture {
	t.Helper()
	logs := &bytes.Buffer{}
	repo := &destRepo{byID: map[shared.ID]*integrationdom.Integration{}}
	rec := &destRecorder{}
	s := &IntegrationService{
		repo: repo, encryptor: crypto.NewNoOpEncryptor(), notificationFactory: refusingFactory{},
		logger:           logger.New(logger.Config{Level: "debug", Format: "json", Output: logs}),
		testRateLimitMap: map[string]time.Time{},
	}
	s.SetDestinationNotifier(rec)
	return &destFixture{t: t, svc: s, repo: repo, rec: rec, logs: logs}
}

func (f *destFixture) add(provider integrationdom.Provider, category integrationdom.Category, name, creds string, meta map[string]any) *integrationdom.Integration {
	f.t.Helper()
	i := integrationdom.NewIntegration(shared.NewID(), shared.NewID(), name, category, provider, integrationdom.AuthTypeToken)
	if creds != "" {
		i.SetCredentials(creds)
	}
	if meta != nil {
		i.SetMetadata(meta)
	}
	f.repo.byID[i.ID()] = i
	return i
}

func ptr[T any](v T) *T { return &v }

const (
	hookOld      = "https://8.8.8.8/services/T0OLD/B0OLD/SECRETOLDPART"
	hookNew      = "https://1.1.1.1/services/T0NEW/B0NEW/SECRETNEWPART?token=QSECRET"
	hookSameHost = "https://8.8.8.8/services/T0OTHER/B0OTHER/SECRETOTHERPART"
)

var secretBits = []string{"SECRETOLDPART", "SECRETNEWPART", "SECRETOTHERPART", "QSECRET", "T0NEW", "/services", "token=", "bot-secret-token", "-100777chat", "https://"}

func (f *destFixture) noSecrets() {
	f.t.Helper()
	all := f.logs.String()
	for _, c := range f.rec.calls {
		all += fmt.Sprintf(" %v", c)
	}
	for _, b := range secretBits {
		if strings.Contains(all, b) {
			f.t.Errorf("a secret part %q reached the notice or the logs: %s", b, all)
		}
	}
}

func (f *destFixture) one(change, host string) {
	f.t.Helper()
	if len(f.rec.calls) != 1 {
		f.t.Fatalf("notices = %d (%+v), want 1", len(f.rec.calls), f.rec.calls)
	}
	c := f.rec.calls[0]
	if c.change != change || c.host != host {
		f.t.Errorf("notice = %+v, want %s with host %q", c, change, host)
	}
}

func TestDestinationNotice_NotificationProviders(t *testing.T) {
	ctx := context.Background()
	actor := shared.NewID().String()

	for _, p := range []integrationdom.Provider{integrationdom.ProviderSlack, integrationdom.ProviderTeams, integrationdom.ProviderWebhook} {
		t.Run(string(p)+" another host", func(t *testing.T) {
			f := newDestFixture(t)
			i := f.add(p, integrationdom.CategoryNotification, "alerts", hookOld, nil)
			_, err := f.svc.UpdateNotificationIntegration(ctx, i.ID().String(), i.TenantID().String(),
				UpdateNotificationIntegrationInput{Credentials: ptr(hookNew), ActorID: actor})
			if err != nil {
				t.Fatal(err)
			}
			f.one(DestinationChanged, "1.1.1.1")
			if c := f.rec.calls[0]; c.actor != actor || c.tenant != i.TenantID() || c.name != "alerts" || c.id != i.ID().String() || c.provider != string(p) {
				t.Errorf("call = %+v", c)
			}
			f.noSecrets()
		})
		t.Run(string(p)+" new URL on the same host", func(t *testing.T) {
			f := newDestFixture(t)
			i := f.add(p, integrationdom.CategoryNotification, "alerts", hookOld, nil)
			if _, err := f.svc.UpdateNotificationIntegration(ctx, i.ID().String(), i.TenantID().String(),
				UpdateNotificationIntegrationInput{Credentials: ptr(hookSameHost), ActorID: actor}); err != nil {
				t.Fatal(err)
			}
			f.one(DestinationChanged, "8.8.8.8")
			f.noSecrets()
		})
		t.Run(string(p)+" same URL saved again", func(t *testing.T) {
			f := newDestFixture(t)
			i := f.add(p, integrationdom.CategoryNotification, "alerts", hookOld, nil)
			if _, err := f.svc.UpdateNotificationIntegration(ctx, i.ID().String(), i.TenantID().String(),
				UpdateNotificationIntegrationInput{Credentials: ptr(hookOld), ActorID: actor}); err != nil {
				t.Fatal(err)
			}
			if len(f.rec.calls) != 0 {
				t.Errorf("an unchanged URL was announced: %+v", f.rec.calls)
			}
		})
	}

	t.Run("name, severity and template edits are not a destination change", func(t *testing.T) {
		f := newDestFixture(t)
		i := f.add(integrationdom.ProviderSlack, integrationdom.CategoryNotification, "alerts", hookOld, map[string]any{"channel_name": "#a"})
		if _, err := f.svc.UpdateNotificationIntegration(ctx, i.ID().String(), i.TenantID().String(),
			UpdateNotificationIntegrationInput{Name: ptr("renamed"), EnabledSeverities: []string{"critical"},
				MessageTemplate: ptr("{title}"), ChannelName: ptr("#b"), ActorID: actor}); err != nil {
			t.Fatal(err)
		}
		if len(f.rec.calls) != 0 {
			t.Errorf("an edit that keeps the destination was announced: %+v", f.rec.calls)
		}
	})

	t.Run("splunk another hec host", func(t *testing.T) {
		f := newDestFixture(t)
		i := f.add(integrationdom.ProviderSplunk, integrationdom.CategoryNotification, "siem", "hec-token-old", map[string]any{"hec_url": "https://8.8.8.8:8088/services/collector"})
		if _, err := f.svc.UpdateNotificationIntegration(ctx, i.ID().String(), i.TenantID().String(),
			UpdateNotificationIntegrationInput{Credentials: ptr("hec-token-new"), ActorID: actor,
				Metadata: map[string]any{"hec_url": "https://1.1.1.1:8088/services/collector/event?channel=QSECRET"}}); err != nil {
			t.Fatal(err)
		}
		f.one(DestinationChanged, "1.1.1.1:8088")
		f.noSecrets()
	})
	t.Run("splunk index edit keeps the destination", func(t *testing.T) {
		f := newDestFixture(t)
		i := f.add(integrationdom.ProviderSplunk, integrationdom.CategoryNotification, "siem", "hec-token-old", map[string]any{"hec_url": "https://8.8.8.8:8088/services/collector"})
		if _, err := f.svc.UpdateNotificationIntegration(ctx, i.ID().String(), i.TenantID().String(),
			UpdateNotificationIntegrationInput{ActorID: actor, Metadata: map[string]any{"hec_url": "https://8.8.8.8:8088/services/collector", "index": "main"}}); err != nil {
			t.Fatal(err)
		}
		if len(f.rec.calls) != 0 {
			t.Errorf("announced: %+v", f.rec.calls)
		}
	})

	t.Run("telegram another chat names no chat", func(t *testing.T) {
		f := newDestFixture(t)
		i := f.add(integrationdom.ProviderTelegram, integrationdom.CategoryNotification, "tg", "bot-secret-token", map[string]any{"chat_id": "-100111"})
		if _, err := f.svc.UpdateNotificationIntegration(ctx, i.ID().String(), i.TenantID().String(),
			UpdateNotificationIntegrationInput{ChannelID: ptr("-100777chat"), ActorID: actor}); err != nil {
			t.Fatal(err)
		}
		f.one(DestinationChanged, "")
		f.noSecrets()
	})
	t.Run("telegram same chat", func(t *testing.T) {
		f := newDestFixture(t)
		i := f.add(integrationdom.ProviderTelegram, integrationdom.CategoryNotification, "tg", "bot-secret-token", map[string]any{"chat_id": "-100111"})
		if _, err := f.svc.UpdateNotificationIntegration(ctx, i.ID().String(), i.TenantID().String(),
			UpdateNotificationIntegrationInput{ChannelID: ptr("-100111"), Name: ptr("tg2"), ActorID: actor}); err != nil {
			t.Fatal(err)
		}
		if len(f.rec.calls) != 0 {
			t.Errorf("announced: %+v", f.rec.calls)
		}
	})

	t.Run("email another relay host names the relay", func(t *testing.T) {
		f := newDestFixture(t)
		i := f.add(integrationdom.ProviderEmail, integrationdom.CategoryNotification, "mail", "", nil)
		if err := f.svc.setEmailCredentials(i, smtpCredsJSON+`}`, false); err != nil {
			t.Fatal(err)
		}
		upd := `{"smtp_host":"mx.other.example","smtp_port":587,"use_starttls":true,"username":"u2","password":"bot-secret-token","to_emails":["soc@example.com"]}`
		if _, err := f.svc.UpdateNotificationIntegration(ctx, i.ID().String(), i.TenantID().String(),
			UpdateNotificationIntegrationInput{Credentials: ptr(upd), ActorID: actor}); err != nil {
			t.Fatal(err)
		}
		f.one(DestinationChanged, "mx.other.example")
		f.noSecrets()
	})
	t.Run("email other recipients on the same relay", func(t *testing.T) {
		f := newDestFixture(t)
		i := f.add(integrationdom.ProviderEmail, integrationdom.CategoryNotification, "mail", "", nil)
		if err := f.svc.setEmailCredentials(i, smtpCredsJSON+`}`, false); err != nil {
			t.Fatal(err)
		}
		upd := `{"smtp_host":"smtp.example.com","smtp_port":587,"use_starttls":true,"to_emails":["someone-else@example.com"]}`
		if _, err := f.svc.UpdateNotificationIntegration(ctx, i.ID().String(), i.TenantID().String(),
			UpdateNotificationIntegrationInput{Credentials: ptr(upd), ActorID: actor}); err != nil {
			t.Fatal(err)
		}
		f.one(DestinationChanged, "smtp.example.com")
		if strings.Contains(fmt.Sprint(f.rec.calls), "example.com\"") && strings.Contains(fmt.Sprint(f.rec.calls), "someone-else") {
			t.Error("a recipient address reached the notice")
		}
	})
	t.Run("email same recipients and relay", func(t *testing.T) {
		f := newDestFixture(t)
		i := f.add(integrationdom.ProviderEmail, integrationdom.CategoryNotification, "mail", "", nil)
		if err := f.svc.setEmailCredentials(i, smtpCredsJSON+`}`, false); err != nil {
			t.Fatal(err)
		}
		upd := `{"smtp_host":"smtp.example.com","smtp_port":587,"use_starttls":true,"to_emails":["soc@example.com"],"from_name":"New name"}`
		if _, err := f.svc.UpdateNotificationIntegration(ctx, i.ID().String(), i.TenantID().String(),
			UpdateNotificationIntegrationInput{Credentials: ptr(upd), ActorID: actor}); err != nil {
			t.Fatal(err)
		}
		if len(f.rec.calls) != 0 {
			t.Errorf("announced: %+v", f.rec.calls)
		}
	})

	t.Run("another organization's integration is not touched or announced", func(t *testing.T) {
		f := newDestFixture(t)
		i := f.add(integrationdom.ProviderSlack, integrationdom.CategoryNotification, "alerts", hookOld, nil)
		_, err := f.svc.UpdateNotificationIntegration(ctx, i.ID().String(), shared.NewID().String(),
			UpdateNotificationIntegrationInput{Credentials: ptr(hookNew), ActorID: actor})
		if err == nil || len(f.rec.calls) != 0 || f.repo.updates != 0 {
			t.Errorf("err %v, notices %d, saves %d: want a refusal and nothing else", err, len(f.rec.calls), f.repo.updates)
		}
	})
}

func TestDestinationNotice_CreateAnnounces(t *testing.T) {
	f := newDestFixture(t)
	tenant := shared.NewID()
	actor := shared.NewID().String()
	_, err := f.svc.CreateNotificationIntegration(context.Background(), CreateNotificationIntegrationInput{
		TenantID: tenant.String(), Name: "new hook", Provider: "slack", AuthType: "token", Credentials: hookNew, ActorID: actor,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.one(DestinationAdded, "1.1.1.1")
	if c := f.rec.calls[0]; c.tenant != tenant || c.actor != actor || c.name != "new hook" {
		t.Errorf("call = %+v", c)
	}
	f.noSecrets()
}

func TestDestinationNotice_Ticketing(t *testing.T) {
	ctx := context.Background()
	actor := shared.NewID().String()
	mk := func(f *destFixture) *integrationdom.Integration {
		i := f.add(integrationdom.ProviderJira, integrationdom.CategoryTicketing, "jira", "user:token-secret", nil)
		i.SetBaseURL("https://8.8.8.8/jira")
		return i
	}
	t.Run("another base host", func(t *testing.T) {
		f := newDestFixture(t)
		i := mk(f)
		if _, err := f.svc.UpdateIntegration(ctx, i.ID().String(), i.TenantID().String(), UpdateIntegrationInput{
			BaseURL: ptr("https://1.1.1.1/jira?x=QSECRET"), Credentials: ptr("user:token-new"), ActorID: actor}); err != nil {
			t.Fatal(err)
		}
		f.one(DestinationChanged, "1.1.1.1")
		f.noSecrets()
	})
	t.Run("a name edit", func(t *testing.T) {
		f := newDestFixture(t)
		i := mk(f)
		if _, err := f.svc.UpdateIntegration(ctx, i.ID().String(), i.TenantID().String(), UpdateIntegrationInput{
			Name: ptr("renamed"), BaseURL: ptr("https://8.8.8.8/jira"), ActorID: actor}); err != nil {
			t.Fatal(err)
		}
		if len(f.rec.calls) != 0 {
			t.Errorf("announced: %+v", f.rec.calls)
		}
	})
}

func TestNoticeHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://hooks.example.com/services/T/B/SECRET":  "hooks.example.com",
		"https://User:Pass@Hooks.Example.com:8443/x?y=z": "hooks.example.com:8443",
		"hooks.example.com/services/SECRET":              "",
		"":                                               "",
		"https://":                                       "",
		"https://exa mple.com/SECRET":                    "",
		"https://[::1]:8088/x":                           "[::1]:8088",
		"https://host.example.com\x00/SECRET":            "",
		"https://evil.example.com@good.example.com/p":    "good.example.com",
	} {
		if got := noticeHost(in); got != want {
			t.Errorf("noticeHost(%q) = %q, want %q", in, got, want)
		}
	}
	if got := plainHost("smtp.Example.com"); got != "smtp.example.com" {
		t.Errorf("plainHost = %q", got)
	}
	for _, bad := range []string{"smtp.example.com/secret", "a b", "https://x", "smtp.example.com?k=v", strings.Repeat("a", 300)} {
		if got := plainHost(bad); got != "" {
			t.Errorf("plainHost(%q) = %q, want none", bad, got)
		}
	}
}
