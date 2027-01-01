package httpsec

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
)

// dialLog refuses every dial and records where it was asked to go.
func dialLog(asked *[]string) guardedDialer {
	res := &tableResolver{answers: map[string][]string{
		"api.github.com":      {"203.0.113.10"},
		"login.example.com":   {"203.0.113.20"},
		"direct.example.com":  {"203.0.113.30"},
		"blocked.example.com": {"127.0.0.1"},
	}}
	return guardedDialer{resolver: res, dial: func(_ context.Context, _, addr string) (net.Conn, error) {
		*asked = append(*asked, addr)
		return nil, errors.New("no network in this test")
	}}
}

// A held route sends nothing, neither to the proxy nor around it; what was
// set to connect directly still does.
func TestHeldRoutes(t *testing.T) {
	routes := HeldRoutes(RouteSettings{Default: "main",
		Routes:  map[Class]string{ClassIdentity: RouteDirect},
		NoProxy: []string{"direct.example.com", "not a name"}})
	if routes == nil {
		t.Fatal("no table: traffic would take the server's own routes")
	}
	var asked []string
	d := dialLog(&asked)
	opts := []ClientOption{UsingRoutes(routes), ForClass(ClassSourceControl), PlatformChosen()}

	if err := get(t, d, "https://api.github.com/", opts...); !errors.Is(err, ErrRouteHeld) || len(asked) != 0 {
		t.Fatalf("held class: err %v, dialed %v", err, asked)
	}
	if err := get(t, d, "https://direct.example.com/", opts...); errors.Is(err, ErrRouteHeld) ||
		!slices.Equal(asked, []string{"203.0.113.30:443"}) {
		t.Fatalf("reach directly: err %v, dialed %v", err, asked)
	}
	asked = nil
	if err := get(t, d, "https://login.example.com/", UsingRoutes(routes), ForClass(ClassIdentity)); errors.Is(err, ErrRouteHeld) ||
		!slices.Equal(asked, []string{"203.0.113.20:443"}) {
		t.Fatalf("direct class: err %v, dialed %v", err, asked)
	}
	if err := get(t, d, "https://blocked.example.com/", opts...); !errors.Is(err, ErrBlockedDestination) {
		t.Fatalf("blocked: %v", err)
	}
	if held := routes.HeldClasses(); slices.Contains(held, ClassIdentity) || !slices.Contains(held, ClassAI) {
		t.Fatalf("held classes %v", held)
	}
	if got := ClassifyEgress(ErrRouteHeld); got != "held" {
		t.Fatalf("problem %q", got)
	}
}

func TestCompiledHeldProxy(t *testing.T) {
	routes, err := CompileRoutes(RouteSettings{Default: "main",
		Proxies: []RouteProxy{{ID: "main", URL: "http://10.1.2.3:3128", Username: "svc"}, {ID: "open", URL: "http://10.1.2.4:3128"}},
		Routes:  map[Class]string{ClassAI: "open"},
		Held:    []string{"main"}})
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	d := dialLog(&asked)
	err = get(t, d, "https://api.github.com/", UsingRoutes(routes), ForClass(ClassSourceControl))
	if !errors.Is(err, ErrRouteHeld) || len(asked) != 0 {
		t.Fatalf("held proxy: err %v, dialed %v", err, asked)
	}
	err = get(t, d, "https://api.github.com/", UsingRoutes(routes), ForClass(ClassAI))
	if errors.Is(err, ErrRouteHeld) || !slices.Equal(asked, []string{"10.1.2.4:3128"}) {
		t.Fatalf("other proxy: err %v, dialed %v", err, asked)
	}
}
