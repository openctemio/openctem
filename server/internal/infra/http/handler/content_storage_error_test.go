package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/contentpack"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Every page that stores or reads content says that the file storage does
// not answer, as a 503 with its own code, and never why.
func TestContentHandlersSayTheStorageDoesNotAnswer(t *testing.T) {
	err := fmt.Errorf("%w: store content pack: %w", contentpack.ErrStorageUnavailable, errors.New("dial tcp 192.0.2.7:9000: connection refused"))
	log := logger.NewNop()
	for name, write := range map[string]func(http.ResponseWriter, error){
		"packs":   NewContentPackHandler(nil, log).handleError,
		"catalog": NewContentCatalogHandler(nil, log).handleError,
		"publish": NewContentCatalogHandler(nil, log).handlePublishError,
		"sources": NewContentSourceHandler(nil, log).handleError,
	} {
		w := httptest.NewRecorder()
		write(w, err)
		var got apierror.Error
		if jerr := json.Unmarshal(w.Body.Bytes(), &got); jerr != nil {
			t.Fatalf("%s: %v", name, jerr)
		}
		if w.Code != http.StatusServiceUnavailable || got.Code != apierror.CodeFileStorageUnavailable ||
			!strings.Contains(got.Message, "The file storage does not answer") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "192.0.2.7") {
			t.Errorf("%s says where the storage is: %s", name, w.Body)
		}
	}
}
