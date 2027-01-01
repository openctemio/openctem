package bountysource

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// scriptedResolver answers every name with fixed addresses.
type scriptedResolver map[string][]net.IP

func (r scriptedResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips, ok := r[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	out := make([]net.IPAddr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, net.IPAddr{IP: ip})
	}
	return out, nil
}

// openPrivateRange opens 10.0.0.0/8 as an operator would in the console, for
// this test only.
func openPrivateRange(t *testing.T) {
	t.Helper()
	before := httpsec.ConsolePrivateCIDRs()
	if err := httpsec.SetConsolePrivateCIDRs([]string{"10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = httpsec.SetConsolePrivateCIDRs(before) })
	// The installation's own policy now reaches the range.
	if _, err := httpsec.CheckDestination(t.Context(), "https://10.1.2.3/scope.txt"); err != nil {
		t.Fatalf("the opened range is not open for the installation: %v", err)
	}
}

// A scope file on a private address is refused, even where the operator
// opened that range for the installation's integrations.
func TestFetchFile_PrivateAddressRefusedWithRangesOpened(t *testing.T) {
	openPrivateRange(t)
	_, err := New().FetchFile(context.Background(), "https://10.1.2.3/scope.txt")
	if !errors.Is(err, httpsec.ErrBlockedDestination) {
		t.Fatalf("err = %v, want the guard's refusal", err)
	}
}

// A scope file on a name that resolves to a private address is refused the
// same way: the decision is made on the address the dial would use.
func TestFetchFile_NameResolvingPrivateRefusedWithRangesOpened(t *testing.T) {
	openPrivateRange(t)
	res := scriptedResolver{
		"scope.acme.example":  {net.ParseIP("10.1.2.3")},
		"mixed.acme.example":  {net.ParseIP("198.51.100.7"), net.ParseIP("10.1.2.3")},
		"public.acme.example": {net.ParseIP("198.51.100.7")},
	}
	// The same client New builds, with a scripted resolver.
	f := NewWithClient(httpsec.RequestPolicyHTTPClientWithResolver(timeout, res), DefaultAPIBase)
	for _, host := range []string{"scope.acme.example", "mixed.acme.example"} {
		_, err := f.FetchFile(context.Background(), "https://"+host+"/scope.txt")
		if !errors.Is(err, httpsec.ErrBlockedDestination) {
			t.Errorf("%s: err = %v, want the guard's refusal", host, err)
		}
	}
	// The API fetch uses the same client.
	f = NewWithClient(httpsec.RequestPolicyHTTPClientWithResolver(timeout, res), "https://scope.acme.example/v1")
	if _, _, err := f.FetchAPI(context.Background(), "acme", "jdoe", "tok"); !errors.Is(err, httpsec.ErrBlockedDestination) {
		t.Errorf("api: err = %v, want the guard's refusal", err)
	}
}
