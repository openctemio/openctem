package routes

// GET /assets and POST /assets/search on the list query contract, over the
// real routes: old params still work and say they are deprecated, unknown
// params are refused without echoing them back as data, and a document
// with an OR across fields never reaches outside the caller's data scope.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestAssetsList_LegacyParamsDeprecated(t *testing.T) {
	h := newDSHarness(t)
	path := "/api/v1/assets?types=" + "host,domain,subdomain,ip_address,service,application" + "&per_page=100"
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, h.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Test-User", h.memberA.String())
	req.Header.Set("Authorization", "Test "+h.memberA.String())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if resp.Header.Get("Deprecation") == "" || resp.Header.Get("Sunset") == "" ||
		!strings.Contains(strings.Join(resp.Header.Values("Warning"), " "), "use type") {
		t.Fatalf("old param without deprecation headers: %v", resp.Header)
	}
}

func TestAssetsList_UnknownParamRefusedWithoutEcho(t *testing.T) {
	h := newDSHarness(t)
	const secret = "zz-secret-value-zz"
	for _, path := range []string{
		"/api/v1/assets?nonsense=" + secret,
		"/api/v1/assets?name_contains=a&" + secret + "=1",
	} {
		code, body := h.do(h.owner, true, http.MethodGet, path, nil)
		if code != http.StatusBadRequest {
			t.Fatalf("%s: status %d: %s", path, code, body)
		}
		if strings.Contains(body, secret) {
			t.Fatalf("%s: the error echoes the value: %s", path, body)
		}
	}
}

func TestAssetsSearch_DocumentStaysInScope(t *testing.T) {
	h := newDSHarness(t)
	doc := map[string]any{"v": 1, "filter": map[string]any{"any": []any{
		map[string]any{"field": "id", "op": "in", "value": []any{h.assetA.String(), h.assetB.String()}},
		map[string]any{"field": "risk_score", "op": "gte", "value": 0},
	}}, "page": map[string]any{"page": 1, "per_page": 100}}

	code, body := h.do(h.memberA, false, http.MethodPost, "/api/v1/assets/search", doc)
	if code != http.StatusOK {
		t.Fatalf("member: status %d: %s", code, body)
	}
	if !strings.Contains(body, dsMarkerAssetA) || strings.Contains(body, dsMarkerAssetB) {
		t.Fatalf("member must see A1 only: %s", body)
	}
	code, body = h.do(h.memberStrict, false, http.MethodPost, "/api/v1/assets/search", doc)
	if code != http.StatusOK || strings.Contains(body, dsMarkerAssetA) || strings.Contains(body, dsMarkerAssetB) {
		t.Fatalf("scopeless member: status %d, leaked: %s", code, body)
	}
	code, body = h.do(h.owner, true, http.MethodPost, "/api/v1/assets/search", doc)
	if code != http.StatusOK || !strings.Contains(body, dsMarkerAssetA) || !strings.Contains(body, dsMarkerAssetB) {
		t.Fatalf("owner: status %d: %s", code, body)
	}
	// A forbidden shape is a 400 with a path, not a full-text search.
	bad := map[string]any{"filter": map[string]any{"field": "tenant_id", "op": "in", "value": []any{"x"}}}
	if code, body = h.do(h.owner, true, http.MethodPost, "/api/v1/assets/search", bad); code != http.StatusBadRequest {
		t.Fatalf("unknown field: status %d: %s", code, body)
	}
}

func TestAssetsList_CursorPagesAndRefusesSort(t *testing.T) {
	h := newDSHarness(t)
	code, body := h.do(h.owner, true, http.MethodGet, "/api/v1/assets?cursor=&per_page=1", nil)
	if code != http.StatusOK || !strings.Contains(body, `"next_cursor"`) {
		t.Fatalf("first keyset page: status %d: %s", code, body)
	}
	if code, body = h.do(h.owner, true, http.MethodGet, "/api/v1/assets?cursor=&sort=name", nil); code != http.StatusBadRequest {
		t.Fatalf("cursor with sort: status %d: %s", code, body)
	}
	if code, body = h.do(h.owner, true, http.MethodGet, "/api/v1/assets?cursor=not-a-cursor", nil); code != http.StatusBadRequest {
		t.Fatalf("bad cursor: status %d: %s", code, body)
	}
}

// GET /assets/networks groups by network as the caller: a member without a
// scope row gets no network, and a bad filter is a 400.
func TestAssetsNetworks_Scoped(t *testing.T) {
	h := newDSHarness(t)
	code, body := h.do(h.memberStrict, false, http.MethodGet, "/api/v1/assets/networks", nil)
	if code != http.StatusOK || !strings.Contains(body, `"data":[]`) {
		t.Fatalf("scopeless member: status %d: %s", code, body)
	}
	if code, body = h.do(h.owner, true, http.MethodGet, "/api/v1/assets/networks?nonsense=1", nil); code != http.StatusBadRequest {
		t.Fatalf("unknown param: status %d: %s", code, body)
	}
}

// Paging by id is the same walk through GET and through a filter document, and
// a position of one order is refused in the other.
func TestAssetsList_CursorByID(t *testing.T) {
	h := newDSHarness(t)
	next := func(body string) string {
		t.Helper()
		var res struct {
			NextCursor string `json:"next_cursor"`
		}
		if err := json.Unmarshal([]byte(body), &res); err != nil || res.NextCursor == "" {
			t.Fatalf("no next_cursor (%v): %s", err, body)
		}
		return res.NextCursor
	}
	code, first := h.do(h.owner, true, http.MethodGet, "/api/v1/assets?cursor=&sort=-id&per_page=1", nil)
	if code != http.StatusOK {
		t.Fatalf("by id: status %d: %s", code, first)
	}
	byID := next(first)
	if !strings.Contains(first, `"text_order":"bytes"`) && !strings.Contains(first, `"text_order":"language"`) {
		t.Errorf("the first page by id does not say how text is sorted: %s", first)
	}
	code, doc := h.do(h.owner, true, http.MethodPost, "/api/v1/assets/search",
		map[string]any{"sort": []string{"-id"}, "page": map[string]any{"cursor": "", "per_page": 1}})
	if code != http.StatusOK || next(doc) != byID {
		t.Fatalf("document by id: status %d: %s", code, doc)
	}
	if code, body := h.do(h.owner, true, http.MethodGet, "/api/v1/assets?sort=-id&per_page=1&cursor="+byID, nil); code != http.StatusOK || strings.Contains(first, `"id":"`+firstAssetID(t, body)+`"`) {
		t.Fatalf("second page: status %d: %s", code, body)
	}
	for _, path := range []string{"/api/v1/assets?cursor=" + byID, "/api/v1/assets?cursor=&sort=id"} {
		if code, body := h.do(h.owner, true, http.MethodGet, path, nil); code != http.StatusBadRequest {
			t.Errorf("%s: status %d: %s", path, code, body)
		}
	}
	if code, body := h.do(h.owner, true, http.MethodPost, "/api/v1/assets/search",
		map[string]any{"page": map[string]any{"cursor": 7}}); code != http.StatusBadRequest {
		t.Errorf("cursor that is no text: status %d: %s", code, body)
	}
}

func firstAssetID(t *testing.T, body string) string {
	t.Helper()
	var res struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &res); err != nil || len(res.Data) == 0 {
		t.Fatalf("no asset (%v): %s", err, body)
	}
	return res.Data[0].ID
}
