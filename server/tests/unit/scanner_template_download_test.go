package unit

import (
	"context"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// The file name of a downloaded template is the template's name, whatever
// characters it has, and never a second part of the header.
func TestScannerTemplateDownload_FileName(t *testing.T) {
	for _, name := range []string{
		"plain-name",
		`say "hi"; filename="other.exe"`,
		"first\r\nX-Injected: yes",
		"Kiểm tra máy chủ",
	} {
		t.Run(name, func(t *testing.T) {
			repo := newScannerTemplateMockRepository()
			svc := newTestScannerTemplateService(repo)
			tenant := shared.NewID().String()
			tmpl, err := svc.CreateTemplate(context.Background(), app.CreateScannerTemplateInput{
				TenantID: tenant, Name: "made", TemplateType: "nuclei", Content: validNucleiYAML(),
			})
			if err != nil {
				t.Fatal(err)
			}
			tmpl.Name = name // as stored; the header must not rely on what create accepts

			ctx := context.WithValue(context.Background(), middleware.TenantIDKey, tenant)
			route := chi.NewRouteContext()
			route.URLParams.Add("id", tmpl.ID.String())
			ctx = context.WithValue(ctx, chi.RouteCtxKey, route)
			rec := httptest.NewRecorder()
			handler.NewScannerTemplateHandler(svc, validator.New(), logger.NewNop()).
				Download(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/download", nil))

			header := rec.Header().Get("Content-Disposition")
			kind, params, err := mime.ParseMediaType(header)
			want := name + tmpl.TemplateType.FileExtension()
			if rec.Code != http.StatusOK || err != nil || kind != "attachment" || len(params) != 1 || params["filename"] != want {
				t.Fatalf("status %d, header %q: %s %v (%v), want the one file name %q", rec.Code, header, kind, params, err, want)
			}
			if strings.ContainsAny(header, "\r\n") {
				t.Errorf("header %q has a line break", header)
			}
			if rec.Body.Len() == 0 {
				t.Error("no content")
			}
		})
	}
}
