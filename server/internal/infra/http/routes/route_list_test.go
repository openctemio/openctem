package routes

// The route list the contract checks read (tools/lint/openapicontract) comes
// from the source of this package, without starting anything. A registration
// the reader cannot follow is missing from it silently, and then every check
// built on the list (documented, authorized, called by someone) misses the
// route too. This registers the real router with every part present and
// compares the two, both ways.

import (
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"
	"unsafe"

	"github.com/openctemio/openctem/server/internal/config"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/tools/lint/openapicontract"
)

// fillHandlers sets every nil handler of h to a zero value, and every nil
// part a handler was given optionally, so no route is left out because a
// feature is switched off. Routes are only registered, never called.
func fillHandlers(h *Handlers) {
	hv := reflect.ValueOf(h).Elem()
	for i := range hv.NumField() {
		f := hv.Field(i)
		if f.Kind() != reflect.Pointer || f.Type().Elem().Kind() != reflect.Struct ||
			!strings.HasSuffix(f.Type().Elem().PkgPath(), "/http/handler") {
			continue
		}
		if f.IsNil() {
			f.Set(reflect.New(f.Type().Elem()))
		}
		fillParts(f.Elem(), 0)
	}
}

// fillParts sets the nil pointers to structs of this module inside v.
func fillParts(v reflect.Value, depth int) {
	for i := range v.NumField() {
		f := v.Field(i)
		if f.Kind() != reflect.Pointer || f.Type().Elem().Kind() != reflect.Struct || !f.IsNil() ||
			!strings.Contains(f.Type().Elem().PkgPath(), "/openctem/server/internal/") {
			continue
		}
		f = reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem() //nolint:gosec // test: sets an unexported field
		f.Set(reflect.New(f.Type().Elem()))
		if depth < 1 {
			fillParts(f.Elem(), depth+1)
		}
	}
}

func startedRoutes(t *testing.T) map[openapicontract.Op]bool {
	t.Helper()
	var h Handlers
	fillHandlers(&h)
	cfg := &config.Config{}
	cfg.Auth.Provider = config.AuthProviderHybrid
	router := infrahttp.NewChiRouter()
	Register(router, h, cfg, logger.NewNop(), AuthConfig{Provider: cfg.Auth.Provider}, nil, nil, nil, nil, nil)

	out := map[openapicontract.Op]bool{}
	if err := router.Walk(func(method, path string, _ http.Handler) error {
		if len(path) > 1 {
			path = strings.TrimSuffix(path, "/")
		}
		out[openapicontract.Op{Method: method, Path: openapicontract.NormalizePath(path)}] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRouteListMatchesStartedRouter(t *testing.T) {
	listed, err := openapicontract.Routes(".")
	if err != nil {
		t.Fatal(err)
	}
	started := startedRoutes(t)
	if len(started) < 1000 {
		t.Fatalf("only %d routes started: the router in this test lost most of them", len(started))
	}
	var unlisted, unstarted []string
	for op := range started {
		if _, ok := listed[op]; !ok {
			unlisted = append(unlisted, op.String())
		}
	}
	for op, pos := range listed {
		if !started[op] {
			unstarted = append(unstarted, op.String()+"  (registered at "+pos+")")
		}
	}
	sort.Strings(unlisted)
	sort.Strings(unstarted)
	if len(unlisted) > 0 {
		t.Errorf("%d served route(s) are missing from the route list, so no contract check sees them: teach\n"+
			"tools/lint/openapicontract to read how they are registered\n  %s", len(unlisted), strings.Join(unlisted, "\n  "))
	}
	if len(unstarted) > 0 {
		t.Errorf("%d listed route(s) are not served with every part present: give this test's router the part\n"+
			"that switches them on, or remove the registration\n  %s", len(unstarted), strings.Join(unstarted, "\n  "))
	}
}
