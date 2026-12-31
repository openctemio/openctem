package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type endlessCSV struct{}

func (endlessCSV) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

// Neither answer may look like a finished import. No row is written, so the
// service needs no repository.
func TestAssetImportHandler_NotFinished(t *testing.T) {
	h := NewAssetImportHandler(asset.NewAssetImportService(nil, logger.NewNop()), logger.NewNop())
	post := func(body io.Reader, timeout time.Duration) *httptest.ResponseRecorder {
		ctx := context.WithValue(context.Background(), middleware.TenantIDKey, shared.NewID().String())
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		w := httptest.NewRecorder()
		h.ImportCSV(w, httptest.NewRequest(http.MethodPost, "/api/v1/assets/import/csv", body).WithContext(ctx))
		return w
	}

	w := post(io.LimitReader(endlessCSV{}, MaxAssetCSVImportBody+1), time.Minute)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over the limit: %d %s", w.Code, w.Body)
	}

	w = post(io.LimitReader(endlessCSV{}, 0), time.Minute)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("empty body: %d %s", w.Code, w.Body)
	}

	// Too little time left for a batch.
	w = post(strings.NewReader("name,type\na.example.com,subdomain\n"), time.Second)
	var answer struct {
		Code    string                  `json:"code"`
		Details asset.AssetImportResult `json:"details"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusServiceUnavailable || answer.Code != "IMPORT_UNFINISHED" ||
		!answer.Details.Unfinished || w.Header().Get("Retry-After") == "" {
		t.Fatalf("out of time: %d %s", w.Code, w.Body)
	}
}
