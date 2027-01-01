package assetnotice

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// listOf is n assets; the first exposed of them are known ones that became
// internet-facing and the first edge of them are on a shared provider edge.
func listOf(n, exposed, edge int) []notification.NoticeAsset {
	out := make([]notification.NoticeAsset, n)
	for i := range out {
		out[i] = notification.NoticeAsset{Name: fmt.Sprintf("h%04d.example.com", i), Type: "domain", Exposure: "public"}
		out[i].BecameExposed = i < exposed
		if i < edge {
			out[i].EdgeProvider = "Acme CDN"
		}
	}
	return out
}

func nestedCode(t *testing.T, m *notification.Message, key string) string {
	t.Helper()
	n, ok := m.Params[key].(*notification.Message)
	require.True(t, ok, key)
	return n.Code
}

func TestCompose_Codes(t *testing.T) {
	one := listOf(1, 0, 0)
	m := Compose(one).Message
	assert.Equal(t, "asset.discovered_one", m.Code)
	assert.Equal(t, "h0000.example.com", m.Params["asset"])
	assert.Equal(t, "asset.type.domain", nestedCode(t, m, "asset_type"))
	assert.Equal(t, "asset.exposure.public", nestedCode(t, m, "exposure"))

	odd := listOf(1, 1, 0)
	odd[0].Type, odd[0].Exposure = "", "Odd Value"
	m = Compose(odd).Message
	assert.Equal(t, "asset.exposed_one", m.Code)
	assert.Equal(t, "asset.type.other", nestedCode(t, m, "asset_type"))
	assert.Equal(t, "asset.exposure.other", nestedCode(t, m, "exposure"))

	m = Compose(listOf(12, 0, 0)).Message
	assert.Equal(t, "asset.discovered_many", m.Code)
	assert.Equal(t, 12, m.Params["count"])
	assert.Equal(t, 2, m.Params["more"])
	assert.Equal(t, 0, m.Params["shared_count"])

	m = Compose(listOf(5, 5, 2)).Message
	assert.Equal(t, "asset.exposed_many", m.Code)
	assert.Equal(t, 2, m.Params["shared_count"])
	assert.Equal(t, "Acme CDN", m.Params["edge"])

	m = Compose(listOf(5, 2, 0)).Message
	assert.Equal(t, "asset.exposed_mixed", m.Code)
	assert.Equal(t, 3, m.Params["new_count"])
	assert.Equal(t, 2, m.Params["existing_count"])

	m = Compose(listOf(2, 0, 2)).Message
	assert.Equal(t, "asset.discovered_shared_edge", m.Code)
	assert.Equal(t, 2, m.Params["count"])
}

// Names nobody confirmed are never called the organization's new assets.
func TestCompose_ToReviewIsNotCalledNew(t *testing.T) {
	list := listOf(3, 0, 0)
	for i := range list {
		list[i].ToReview = true
	}
	all := Compose(list)
	assert.Equal(t, "asset.review_many", all.Message.Code)
	assert.Equal(t, "3 assets to review", all.Title)

	one := Compose(list[:1])
	assert.Equal(t, "asset.review_one", one.Message.Code)
	assert.NotContains(t, strings.ToLower(one.Title+one.Body), "new ")

	list[0].ToReview = false
	mixed := Compose(list)
	assert.Equal(t, "asset.with_review", mixed.Message.Code)
	assert.Equal(t, "1 new asset on the internet, 2 to review", mixed.Title)
	assert.Equal(t, 1, mixed.Message.Params["count"])
	assert.Equal(t, 2, mixed.Message.Params["review"])
	assert.Equal(t, "h0000.example.com", mixed.Message.Params["names"])
}

// Discovery notices name asset types in words and group counts: never
// "ip_address", "A IP address" or "2000 new assets".
func TestCompose_PlainWords(t *testing.T) {
	for typ, want := range map[string]string{
		"ip_address":   "An IP address was discovered",
		"http_service": "An HTTP service was discovered",
		"host":         "A host was discovered",
	} {
		one := listOf(1, 0, 0)
		one[0].Type = typ
		if body := Compose(one).Body; !strings.HasPrefix(body, want) {
			t.Errorf("%s: %q", typ, body)
		}
	}
	many := Compose(listOf(2500, 1, 0))
	if many.Title != "2,500 assets newly exposed to the internet" {
		t.Errorf("title %q", many.Title)
	}
	if !strings.Contains(many.Body, "2,499 new and 1 existing asset is now reachable") || !strings.Contains(many.Body, "and 2,490 more") {
		t.Errorf("body %q", many.Body)
	}
	// The listed names are data (host names are dotted by nature); the words
	// around them are what is checked.
	words, _, _ := strings.Cut(many.Body, "including:")
	for _, s := range []string{many.Title, words} {
		if p := notifymsg.RawTextProblems(s); len(p) != 0 {
			t.Errorf("raw %q in %q", p, s)
		}
	}
}
