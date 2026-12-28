package integration

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/notifier"
	"github.com/openctemio/openctem/server/pkg/crypto"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type recordingChannel struct {
	notifier.Client
	sent   []notifier.Message
	refuse bool
}

func (c *recordingChannel) CreateClient(notifier.Config) (notifier.Client, error) { return c, nil }

func (c *recordingChannel) Send(_ context.Context, m notifier.Message) (*notifier.SendResult, error) {
	c.sent = append(c.sent, m)
	if c.refuse {
		return &notifier.SendResult{Error: "status 500"}, nil
	}
	return &notifier.SendResult{Success: true}, nil
}

func TestSendNotificationPassesTheEventOn(t *testing.T) {
	tenant := shared.NewID()
	intg := integrationdom.NewIntegration(shared.NewID(), tenant, "hook", integrationdom.CategoryNotification,
		integrationdom.ProviderWebhook, integrationdom.AuthTypeToken)
	intg.SetConnected()
	intg.SetCredentials("https://hooks.example.com/in")
	ch := &recordingChannel{}
	s := &IntegrationService{repo: &notifRepo{intg: intg}, encryptor: crypto.NewNoOpEncryptor(), notificationFactory: ch, logger: logger.NewNop()}
	in := SendNotificationInput{IntegrationID: intg.ID().String(), TenantID: tenant.String(), Title: "t", Severity: "high",
		EventType: string(integrationdom.EventTypeWorkflowNotification), IdempotencyKey: "automation-1", FindingID: "f-1"}
	if res, err := s.SendNotification(context.Background(), in); err != nil || !res.Success || len(ch.sent) != 1 {
		t.Fatalf("send: %+v %v", res, err)
	}
	if m := ch.sent[0]; m.EventType != in.EventType || m.EventVersion != 1 || m.IdempotencyKey != in.IdempotencyKey || m.FindingID != in.FindingID {
		t.Errorf("sent %+v", m)
	}

	in.TenantID = shared.NewID().String()
	if _, err := s.SendNotification(context.Background(), in); err == nil || len(ch.sent) != 1 {
		t.Errorf("another organization's channel: %v, %d sent", err, len(ch.sent))
	}
}

type oneExtension struct {
	integrationdom.NotificationExtensionRepository
	ext *integrationdom.NotificationExtension
}

func (o oneExtension) GetByIntegrationID(context.Context, integrationdom.ID) (*integrationdom.NotificationExtension, error) {
	return o.ext, nil
}

// A caller must tell a message the channel does not want from one that got lost.
func TestSendNotificationSaysWhyNothingWasSent(t *testing.T) {
	tenant := shared.NewID()
	for want, prepare := range map[SendReason]func(*integrationdom.Integration, *recordingChannel, *integrationdom.NotificationExtension){
		"": func(*integrationdom.Integration, *recordingChannel, *integrationdom.NotificationExtension) {},
		SendNotDelivered: func(_ *integrationdom.Integration, c *recordingChannel, _ *integrationdom.NotificationExtension) {
			c.refuse = true
		},
		SendNotConnected: func(i *integrationdom.Integration, _ *recordingChannel, _ *integrationdom.NotificationExtension) {
			i.SetDisconnected()
		},
		SendSeverityOff: func(_ *integrationdom.Integration, _ *recordingChannel, e *integrationdom.NotificationExtension) {
			e.SetEnabledSeverities([]integrationdom.Severity{integrationdom.SeverityCritical})
		},
	} {
		intg := integrationdom.NewIntegration(shared.NewID(), tenant, "hook", integrationdom.CategoryNotification,
			integrationdom.ProviderWebhook, integrationdom.AuthTypeToken)
		intg.SetConnected()
		intg.SetCredentials("https://hooks.example.com/in")
		ch, ext := &recordingChannel{}, integrationdom.NewNotificationExtension(intg.ID())
		prepare(intg, ch, ext)
		s := &IntegrationService{repo: &notifRepo{intg: intg}, encryptor: crypto.NewNoOpEncryptor(), notificationFactory: ch,
			notificationExtRepo: oneExtension{ext: ext}, logger: logger.NewNop()}
		res, err := s.SendNotification(context.Background(), SendNotificationInput{IntegrationID: intg.ID().String(), TenantID: tenant.String(),
			Title: "t", Severity: "high", EventType: string(integrationdom.EventTypeWorkflowNotification)})
		if err != nil || res.Reason != want || res.Success != (want == "") {
			t.Errorf("want %q: %+v %v", want, res, err)
		}
	}
}
