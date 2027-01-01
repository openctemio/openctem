package ownersso

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"

	authapp "github.com/openctemio/openctem/server/internal/app/auth"
)

// setupOnly answers the one question wayFor asks.
type setupOnly struct {
	Proofs
	setup *authapp.CompanySetup
}

func (p setupOnly) CompanySetupFor(context.Context, string, string, string) (*authapp.CompanySetup, error) {
	return p.setup, nil
}

// An owner without a password who already has an authenticator can still lose
// the phone: the way says how such a person proves who they are.
func TestTurnOnWay_CompanyAccountWithAnAuthenticator(t *testing.T) {
	cases := map[string]struct {
		setup *authapp.CompanySetup
		want  TurnOnWay
	}{
		"own password or sign-in": {nil, TurnOnWay{Way: WayCode}},
		"a code can be mailed":    {&authapp.CompanySetup{}, TurnOnWay{Way: WayCode, First: FirstMail}},
		"sign in again first": {
			&authapp.CompanySetup{SignInFirst: true},
			TurnOnWay{Way: WayCode, First: FirstMail, SignInFirst: true},
		},
		"no mail": {
			&authapp.CompanySetup{Reason: authapp.SetupReasonNoMail},
			TurnOnWay{Way: WayCode, First: FirstMail, Reason: authapp.SetupReasonNoMail},
		},
		"another organization's connection": {
			&authapp.CompanySetup{Reason: authapp.SetupReasonOtherOrganization},
			TurnOnWay{Way: WayCode},
		},
	}
	for name, c := range cases {
		s := &Service{d: Deps{Proofs: setupOnly{setup: c.setup}}}
		got, err := s.wayFor(context.Background(), Actor{}, authapp.StepUpTOTP)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// The web tests take their turn_on mocks from testdata/turn_on_ways.json: it
// must hold exactly what the server can answer.
func TestTurnOnWay_ListForTheWebTests(t *testing.T) {
	// The wire names of handler.OrganizationSSOTurnOn; another_owner_can is a
	// fact about other owners and not part of the way.
	type wire struct {
		Way         string `json:"way"`
		First       string `json:"first,omitempty"`
		SignInFirst bool   `json:"sign_in_first,omitempty"`
		Reason      string `json:"reason,omitempty"`
	}
	methods := []authapp.StepUpMethod{
		authapp.StepUpTOTP, authapp.StepUpPassword, authapp.StepUpFreshSignIn, "",
	}
	setups := []*authapp.CompanySetup{nil, {}, {SignInFirst: true}}
	for _, reason := range []string{
		authapp.SetupReasonNoMail, authapp.SetupReasonAddress,
		authapp.SetupReasonNotConfirmed, authapp.SetupReasonOtherOrganization,
	} {
		setups = append(setups, &authapp.CompanySetup{Reason: reason})
	}
	answered := map[wire]bool{}
	for _, method := range methods {
		for _, setup := range setups {
			w := turnOnWay(method, setup)
			answered[wire(w)] = true
		}
	}

	raw, err := os.ReadFile("testdata/turn_on_ways.json")
	if err != nil {
		t.Fatal(err)
	}
	var listed map[string]wire
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&listed); err != nil {
		t.Fatal(err)
	}
	seen := map[wire]bool{}
	for name, w := range listed {
		if !answered[w] {
			t.Errorf("%s: the server never answers %+v", name, w)
		}
		seen[w] = true
	}
	for w := range answered {
		if !seen[w] {
			t.Errorf("not in the list: %+v", w)
		}
	}
}
