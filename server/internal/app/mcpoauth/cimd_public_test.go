package mcpoauth

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// A client document is published on the internet. It is fetched from public
// addresses only, also where the installation opened a private range for its
// own integrations.
func TestMetadataFetchIsPublicOnly(t *testing.T) {
	t.Cleanup(func() { _ = httpsec.SetConsolePrivateCIDRs(nil) })
	if err := httpsec.SetConsolePrivateCIDRs([]string{"10.99.99.0/24"}); err != nil {
		t.Fatal(err)
	}
	f := NewHTTPMetadataFetcher()
	const doc = "https://10.99.99.9/client.json"
	for name, fetch := range map[string]func(context.Context, string) error{
		"before the lookup": func(ctx context.Context, u string) error { _, err := f.Fetch(ctx, u); return err },
		"when connecting":   func(ctx context.Context, u string) error { _, err := f.fetchURL(ctx, u); return err },
	} {
		if err := fetch(context.Background(), doc); err == nil || !strings.Contains(err.Error(), httpsec.ErrBlockedDestination.Error()) {
			t.Errorf("%s: %v, want the address refused", name, err)
		}
	}
}
