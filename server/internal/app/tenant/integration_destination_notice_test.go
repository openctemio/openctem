package tenant

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type nameStub struct{ names map[shared.ID]string }

func (n nameStub) GetUserNameByID(_ context.Context, id shared.ID) (string, error) {
	if v, ok := n.names[id]; ok {
		return v, nil
	}
	return "", errors.New("unknown")
}

// failingNotifier refuses the first notice and records the rest.
type failingNotifier struct {
	calls int
	got   []notificationdom.NotificationParams
}

func (f *failingNotifier) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	f.calls++
	if f.calls == 1 {
		return errors.New("storage unavailable")
	}
	f.got = append(f.got, p)
	return nil
}

func destNoticeService(rec LifecycleInAppNotifier, admins []shared.ID, logs *bytes.Buffer, names map[shared.ID]string) *TenantService {
	log := logger.NewNop()
	if logs != nil {
		log = logger.New(logger.Config{Level: "debug", Format: "json", Output: logs})
	}
	return &TenantService{
		lifecycle:         fixedAdmins{ids: admins},
		lifecycleNotifier: rec,
		userInfoProvider:  nameStub{names: names},
		logger:            log,
	}
}

func TestNotifyIntegrationDestination_OthersOnly(t *testing.T) {
	owner, admin, actor := shared.NewID(), shared.NewID(), shared.NewID()
	rec := &recordingNotifier{}
	svc := destNoticeService(rec, []shared.ID{owner, actor, admin}, nil, map[shared.ID]string{actor: "Ann"})
	svc.NotifyIntegrationDestination(context.Background(), shared.NewID(), actor.String(), "changed", "int-1", "Ops alerts", "slack", "hooks.example.com")

	if len(rec.got) != 2 {
		t.Fatalf("notices = %d, want the two other administrators", len(rec.got))
	}
	for _, n := range rec.got {
		p := n.params
		if p.AudienceID == nil || *p.AudienceID == actor {
			t.Errorf("the person who made the change was told: %+v", p.AudienceID)
		}
		if p.ResourceID == nil || *p.ResourceID != actor || p.ListMerge == nil {
			t.Errorf("the notice must be keyed by the person who made the change and merge as a list: %+v", p.ResourceID)
		}
		if p.Audience != notificationdom.AudienceUser {
			t.Errorf("audience = %v, want the person in-app (never an organization channel)", p.Audience)
		}
		if p.URL != "/settings/integrations" || p.ResourceType != "integration_destination_change" || p.Severity != notificationdom.SeverityHigh {
			t.Errorf("type/link/severity = %q %q %q", p.ResourceType, p.URL, p.Severity)
		}
		if m := p.Message; m == nil || m.Code != "integration.destination.changed" ||
			m.Params["who"] != "Ann" || m.Params["integration"] != "Ops alerts" || m.Params["host"] != "hooks.example.com" {
			t.Errorf("message = %+v", p.Message)
		}
		for _, s := range []string{p.Title, p.Body} {
			if !strings.Contains(p.Title+p.Body, "hooks.example.com") || strings.Contains(s, "—") {
				t.Errorf("text %q must show the host and no em dash", s)
			}
		}
	}
}

func TestNotifyIntegrationDestination_Variants(t *testing.T) {
	actor := shared.NewID()
	for _, tc := range []struct {
		change, host, code string
	}{
		{"changed", "", "integration.destination.changed_nohost"},
		{"added", "hec.example.com:8088", "integration.destination.added"},
		{"added", "", "integration.destination.added_nohost"},
	} {
		rec := &recordingNotifier{}
		svc := destNoticeService(rec, []shared.ID{shared.NewID()}, nil, nil)
		svc.NotifyIntegrationDestination(context.Background(), shared.NewID(), actor.String(), tc.change, "int-1", "siem", "splunk", tc.host)
		if len(rec.got) != 1 {
			t.Fatalf("%v: notices = %d", tc, len(rec.got))
		}
		m := rec.got[0].params.Message
		if m == nil || m.Code != tc.code {
			t.Errorf("%v: message = %+v, want %s", tc, m, tc.code)
			continue
		}
		if _, has := m.Params["host"]; has != (tc.host != "") {
			t.Errorf("%v: host param present = %v", tc, has)
		}
		if nested, ok := m.Params["who"].(*notificationdom.Message); !ok || nested.Code != "settings.someone.administrator" {
			t.Errorf("%v: an unknown actor must read as the nested administrator message, got %v", tc, m.Params["who"])
		}
	}
}

// A host that is not a plain host name is never shown, and a long or
// control-laden integration name is cleaned and bounded.
func TestNotifyIntegrationDestination_CleansInput(t *testing.T) {
	rec := &recordingNotifier{}
	svc := destNoticeService(rec, []shared.ID{shared.NewID()}, nil, nil)
	name := "x\u202e\x00" + strings.Repeat("n", 300)
	svc.NotifyIntegrationDestination(context.Background(), shared.NewID(), "", "changed", "int-1", name, "webhook", "https://hooks.example.com/services/SECRETPART")
	if len(rec.got) != 1 {
		t.Fatalf("notices = %d", len(rec.got))
	}
	p := rec.got[0].params
	if strings.Contains(p.Title+p.Body+p.Message.Code, "SECRETPART") {
		t.Fatalf("a URL leaked: %q %q", p.Title, p.Body)
	}
	if _, has := p.Message.Params["host"]; has {
		t.Errorf("a value that is not a host name was shown: %v", p.Message.Params["host"])
	}
	got, _ := p.Message.Params["integration"].(string)
	if strings.ContainsAny(got, "\u202e\x00") || len([]rune(got)) > 100 {
		t.Errorf("integration name = %q, want cleaned and at most 100 characters", got)
	}
}

// One refused notice does not stop the others, an unreadable administrator
// list does not panic, and neither the logs nor the error carry the URL.
func TestNotifyIntegrationDestination_BestEffort(t *testing.T) {
	a, b := shared.NewID(), shared.NewID()
	logs := &bytes.Buffer{}
	rec := &failingNotifier{}
	svc := destNoticeService(rec, []shared.ID{a, b}, logs, nil)
	svc.NotifyIntegrationDestination(context.Background(), shared.NewID(), "", "changed", "int-1", "hook", "slack", "hooks.example.com")
	if rec.calls != 2 || len(rec.got) != 1 {
		t.Fatalf("calls %d delivered %d, want the second administrator told after the first failed", rec.calls, len(rec.got))
	}
	if strings.Contains(logs.String(), "SECRETPART") || strings.Contains(logs.String(), "https://") {
		t.Errorf("a URL reached the logs: %s", logs.String())
	}

	svc = &TenantService{lifecycle: nil, lifecycleNotifier: rec, logger: logger.NewNop()}
	svc.NotifyIntegrationDestination(context.Background(), shared.NewID(), "", "changed", "int-1", "hook", "slack", "")
	svc = &TenantService{logger: logger.NewNop()}
	svc.NotifyIntegrationDestination(context.Background(), shared.NewID(), "", "changed", "int-1", "hook", "slack", "")
}
