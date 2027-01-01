package middleware

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/pkg/logger"
)

func serveSlow(t *testing.T, cfg LoggerConfig, path string, h http.HandlerFunc) string {
	t.Helper()
	var out bytes.Buffer
	log := logger.New(logger.Config{Level: "debug", Format: "text", Output: &out})
	r := chi.NewRouter()
	r.Use(RequestID(), LoggerWithConfig(log, cfg))
	r.Get("/api/v1/assets/{id}", h)
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
	return out.String()
}

func TestSlowRequestNamesTheRouteNotTheID(t *testing.T) {
	const id = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
	line := serveSlow(t, LoggerConfig{SlowRequestThreshold: time.Millisecond}, "/api/v1/assets/"+id,
		func(http.ResponseWriter, *http.Request) { time.Sleep(5 * time.Millisecond) })
	if !strings.Contains(line, `msg="slow http request"`) || !strings.Contains(line, "route=/api/v1/assets/{id}") {
		t.Errorf("no route: %s", line)
	}
	if strings.Contains(line, id) {
		t.Errorf("the line carries the id: %s", line)
	}
}

func TestDownloadsAndStreamsAreNotSlow(t *testing.T) {
	sleep := func(header, value string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if header != "" {
				w.Header().Set(header, value)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	for name, c := range map[string]struct {
		cfg LoggerConfig
		h   http.HandlerFunc
	}{
		"download": {LoggerConfig{}, sleep("Content-Disposition", `attachment; filename="a.csv"`)},
		"stream":   {LoggerConfig{}, sleep("Content-Type", "text/event-stream")},
		"marked":   {LoggerConfig{SlowByDesign: func(*http.Request) bool { return true }}, sleep("", "")},
	} {
		c.cfg.SlowRequestThreshold = time.Millisecond
		if line := serveSlow(t, c.cfg, "/api/v1/assets/x", c.h); strings.Contains(line, "slow http request") {
			t.Errorf("%s: %s", name, line)
		}
	}
}
