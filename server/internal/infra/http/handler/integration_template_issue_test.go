package handler

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func notificationChannelWithTemplate(template string) *integration.IntegrationWithNotification {
	ext := integration.ReconstructNotificationExtension(shared.NewID(), "", "", nil, nil, template, "standard", 5)
	return integration.NewIntegrationWithNotification(integration.Reconstruct(shared.NewID(), shared.NewID(), "c", "",
		integration.CategoryNotification, integration.ProviderTelegram, integration.StatusConnected, "", integration.AuthTypeToken,
		"", "", nil, nil, 60, "", nil, nil, integration.Stats{}, time.Now(), time.Now(), nil), ext)
}

// The channel tells the organization when its stored template is not used
// (or uses old variables), worked out from the text on every read. The
// issue carries a code and variable names, never other template text.
func TestNotificationResponseReportsTheTemplateIssue(t *testing.T) {
	for template, want := range map[string]string{
		"":                          "",
		"{title} on {asset}":        "",
		"{title}\n{url}":            `{"code":"old_variables","variables":["url"],"default_layout":false}`,
		"{title} runbook-x {owner}": `{"code":"unknown_variables","variables":["owner"],"default_layout":true}`,
		`{"text": "{title}"} runbk`: `{"code":"invalid","default_layout":true}`,
	} {
		resp := toIntegrationWithNotificationResponse(notificationChannelWithTemplate(template))
		issue := resp.NotificationExtension.MessageTemplateIssue
		if want == "" {
			if issue != nil {
				t.Errorf("%q: unexpected issue %+v", template, issue)
			}
			continue
		}
		b, err := json.Marshal(issue)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != want {
			t.Errorf("%q: issue %s, want %s", template, b, want)
		}
		if strings.Contains(string(b), "runb") {
			t.Errorf("%q: issue carries template text: %s", template, b)
		}
	}
}
