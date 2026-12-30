package handler

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/findingdetails"
)

// The guard of every answer empties the fields whose name says that they hold a
// secret. What an application is told of a leaked secret has no such name, and
// comes out as it went in.
func TestMCPGuard_KeepsWhatIsToldOfALeakedSecret(t *testing.T) {
	at, yes := time.Date(2026, 12, 30, 1, 2, 3, 0, time.UTC), true
	in := findingdetails.Details{Secret: &findingdetails.Secret{Kind: "stripe-access-token", Service: "stripe", Rule: "Stripe access token", File: "config/shop.env", Line: 12,
		Where: "in_files", FirstSeenAt: &at, LastSeenAt: &at, Match: "SHOP_KEY=********", Lines: "# shop\nMODE=live\nSHOP_KEY=********", FirstLine: 10,
		Placeholder: &yes, Passphrase: &yes, Works: &yes, CheckedAt: &at, ReportedRevoked: true, Note: "The value is hidden on purpose.", Next: "A new scan may bring the lines."}}
	if v := reflect.ValueOf(*in.Secret); true {
		for i := range v.NumField() {
			if v.Field(i).IsZero() {
				t.Errorf("%s is not tried", v.Type().Field(i).Name)
			}
		}
	}
	read := func(v any) (out any) {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if want, got := read(in), read(guardUntrusted(in)); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}
