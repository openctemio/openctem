package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/apierror"
)

func TestCampaignFilterError_NamesTheFilterNotTheText(t *testing.T) {
	cases := map[string]string{
		"kind=bogus":                         "kind",
		"stage=nope":                         "stage",
		"type=not-a-type":                    "type",
		"search=" + strings.Repeat("a", 201): "search",
	}
	for q, field := range cases {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/campaigns?"+q, nil)
		_, err := parseCampaignListQuery(r)
		if err == nil {
			t.Fatalf("%s: want an error", q)
		}
		e := campaignFilterError(err)
		if e.Status != http.StatusBadRequest || e.Code != apierror.CodeInvalidFilter {
			t.Fatalf("%s: got %d %s", q, e.Status, e.Code)
		}
		params, _ := e.Details.(map[string]any)["params"].(map[string]string)
		if params["field"] != field {
			t.Errorf("%s: params %v, want field %s", q, e.Details, field)
		}
		if strings.Contains(e.Message, "campaign list filter") || strings.Contains(e.Message, "not-a-type") {
			t.Errorf("%s: message leaks parser text: %q", q, e.Message)
		}
	}
}
