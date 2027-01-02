package integration

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A webhook address with a server name that does not exist and one that leads
// to an internal address are refused with one text.
func TestNotificationWebhookURL_OneAnswerForRefusedHosts(t *testing.T) {
	unknown := validateNotificationWebhookURL(context.Background(), integrationdom.ProviderWebhook, "https://no-such-host.invalid/hook")
	require.ErrorIs(t, unknown, shared.ErrValidation)
	for _, internal := range []string{"https://localhost/hook", "https://10.0.0.7/hook"} {
		require.EqualError(t, validateNotificationWebhookURL(context.Background(), integrationdom.ProviderWebhook, internal), unknown.Error(), internal)
	}
	// What the person can correct in the address itself is still named.
	require.ErrorContains(t, validateNotificationWebhookURL(context.Background(), integrationdom.ProviderWebhook, "ftp://example.com/hook"), "scheme")
}
