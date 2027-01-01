package ssodraft

import (
	"reflect"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func shownReview() Review {
	expires := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	at := time.Date(2026, 12, 30, 9, 24, 0, 0, time.UTC)
	return Review{
		DraftID: shared.NewID(), Revision: 2, Provider: identityprovider.ProviderEntraID, ClientID: "client",
		DirectoryID: "directory", SecretExpiresOn: &expires, PreparedBy: "Alex", PreparedByRole: "admin", PreparedAt: at,
		Test:     ReviewTest{By: "Alex", Account: "alex@example.com", At: at},
		Replaces: "old-client", KeptDomains: []string{"kept.example.com", "kept.example.org"}, KeptRole: "member",
		NewPeopleDomains: []string{"example.com", "example.org"}, NewPeopleRole: "viewer", Members: 42,
	}
}

// Everything an owner is shown moves the fingerprint, except the member count.
func TestApproval_TurnsOnWhatWasShown(t *testing.T) {
	base := shownReview()
	seen := base.Seen()
	if len(seen) != 64 || base.Seen() != seen {
		t.Fatalf("fingerprint %q is not a stable SHA-256", seen)
	}
	// Every field of Review and ReviewTest, so a new one cannot be forgotten.
	var changes func(v reflect.Value, path string)
	changes = func(v reflect.Value, path string) {
		for i := range v.NumField() {
			name := path + v.Type().Field(i).Name
			r := base
			r.NewPeopleDomains = append([]string(nil), base.NewPeopleDomains...)
			r.KeptDomains = append([]string(nil), base.KeptDomains...)
			field := reflect.ValueOf(&r).Elem()
			for _, idx := range v.Type().Field(i).Index {
				if path != "" {
					field = field.FieldByName("Test")
				}
				field = field.Field(idx)
			}
			switch x := field.Interface().(type) {
			case string:
				field.SetString(x + "x")
			case identityprovider.Provider:
				field.SetString(string(identityprovider.ProviderGoogleWorkspace))
			case int:
				field.SetInt(int64(x + 1))
			case bool:
				field.SetBool(!x)
			case shared.ID:
				field.Set(reflect.ValueOf(shared.NewID()))
			case time.Time:
				field.Set(reflect.ValueOf(x.Add(time.Second)))
			case *time.Time:
				later := x.AddDate(0, 0, 1)
				field.Set(reflect.ValueOf(&later))
			case []string:
				field.Set(reflect.ValueOf(append(x, "example.net")))
			case ReviewTest:
				changes(field, "Test.")
				continue
			default:
				t.Fatalf("%s: no way to change %T", name, x)
			}
			if moved, want := r.Seen() != seen, name != "Members"; moved != want {
				t.Errorf("%s: fingerprint moved = %v, want %v", name, moved, want)
			}
		}
	}
	changes(reflect.ValueOf(base), "")

	// The order domains were read in is not a change.
	r := base
	r.NewPeopleDomains = []string{"example.org", "example.com"}
	r.KeptDomains = []string{"kept.example.org", "kept.example.com"}
	if r.Seen() != seen {
		t.Error("the order of the domains moves the fingerprint")
	}
	// Two neighboring values cannot be moved into each other.
	a, b := base, base
	a.PreparedBy, a.PreparedByRole = "Alex a", "dmin"
	b.PreparedBy, b.PreparedByRole = "Alex ", "admin"
	if a.Seen() == b.Seen() {
		t.Error("values run into each other")
	}
}
