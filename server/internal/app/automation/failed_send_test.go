package automation

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/integration"
	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// answeringChannel answers every message with one result.
type answeringChannel struct {
	res  integration.SendNotificationResult
	keys []string
}

func (c *answeringChannel) SendNotification(_ context.Context, in integration.SendNotificationInput) (*integration.SendNotificationResult, error) {
	c.keys = append(c.keys, in.IdempotencyKey)
	return &c.res, nil
}

type keptDeliveries struct {
	automationdom.DeliveryRepository
	kept []*automationdom.Delivery
}

func (k *keptDeliveries) Record(_ context.Context, d *automationdom.Delivery) error {
	k.kept = append(k.kept, d)
	return nil
}

// A message the channel did not take fails its step, and the run says why
// without the address or the secret of the channel. A message the channel does
// not want is no failure: the step is held.
func TestNotificationStep_SaysWhatBecameOfItsMessage(t *testing.T) {
	const address = "https://hooks.example.com/in/s3cr3t"
	for name, c := range map[string]struct {
		res       integration.SendNotificationResult
		status    automationdom.DeliveryStatus
		says      string
		skippedAs string
	}{
		"taken":         {integration.SendNotificationResult{Success: true}, automationdom.DeliverySent, "", ""},
		"not delivered": {integration.SendNotificationResult{Reason: integration.SendNotDelivered, Error: "Post " + address}, automationdom.DeliveryFailed, "did not accept", ""},
		"no reason":     {integration.SendNotificationResult{Error: address}, automationdom.DeliveryFailed, "did not accept", ""},
		"not connected": {integration.SendNotificationResult{Reason: integration.SendNotConnected, Error: address}, automationdom.DeliveryFailed, "not connected", ""},
		"bad settings":  {integration.SendNotificationResult{Reason: integration.SendNotConfigured, Error: address}, automationdom.DeliveryFailed, "settings", ""},
		"severity off":  {integration.SendNotificationResult{Reason: integration.SendSeverityOff, Error: "off"}, automationdom.DeliveryHeld, "", "held:severity_off"},
	} {
		t.Run(name, func(t *testing.T) {
			ch, kept := &answeringChannel{res: c.res}, &keptDeliveries{}
			e := NewWorkflowExecutor(nil, nil, nil, logger.NewNop(), WithExecutorStepAuthorizer(allowAllSteps{}))
			e.notificationHandler = &DefaultNotificationHandler{integrationService: ch, logger: logger.NewNop()}
			e.deliveries = kept
			run := &automationdom.Run{ID: shared.NewID(), TenantID: shared.NewID(), Mode: automationdom.ModeLive}
			execCtx := &ExecutionContext{Run: run, Workflow: &automationdom.Workflow{ID: shared.NewID()}, Context: map[string]any{}}
			node := &automationdom.Node{NodeKey: "n", NodeType: automationdom.NodeTypeNotification, Config: automationdom.NodeConfig{
				NotificationType: automationdom.NotificationTypeWebhook, NotificationConfig: map[string]any{"integration_id": shared.NewID().String()}}}

			_, err := e.executeNotificationNode(context.Background(), execCtx, node)
			if len(kept.kept) != 1 || kept.kept[0].Status != c.status {
				t.Fatalf("recorded %+v, want %s", kept.kept, c.status)
			}
			if (err != nil) != (c.status == automationdom.DeliveryFailed) {
				t.Fatalf("the step ended with %v", err)
			}
			if err != nil && (!strings.Contains(err.Error(), c.says) || strings.Contains(err.Error()+kept.kept[0].Error, "s3cr3t") || strings.Contains(err.Error(), "hooks.")) {
				t.Errorf("says %q", err)
			}
			if tr, _ := execCtx.takeTrace("n"); (c.skippedAs != "") != (tr.Skipped[c.skippedAs] == 1) {
				t.Errorf("trace %+v, want %q", tr, c.skippedAs)
			}
			if len(ch.keys) != 1 {
				t.Errorf("sent %d times", len(ch.keys))
			}
		})
	}
}
