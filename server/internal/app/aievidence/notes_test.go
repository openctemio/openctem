package aievidence

import (
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
)

func TestNotes(t *testing.T) {
	e := Evidence{Parts: []Part{{Field: respField, Text: "x", Cut: true}, {Field: outField, Text: "y"}},
		Missing: []Missing{{reqField, ReasonUnsafe}, {pkgField, ReasonNone}, {outField, ReasonOff}}, Others: 2}
	want := []string{"finding.http_response is a part of what is stored; [cut] marks the places.",
		"Something of finding.http_request is not here: it could not be cleaned safely.",
		"2 more requests and answers are stored and not shown."}
	if got := e.Notes(aipolicy.ClassRestricted); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if got := e.Notes(aipolicy.ClassInternal); !slices.Equal(got, want[1:]) {
		t.Errorf("above the ceiling: %q", got)
	}
}
