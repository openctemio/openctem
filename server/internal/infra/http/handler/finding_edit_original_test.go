package handler

import (
	"reflect"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pentesttext"
)

// A form that loads a text and saves it back must load what is stored: a
// hidden value would otherwise replace the original. Title and description can
// be changed only on a pentest finding, whose form reads the pentest answer;
// of any other finding only the guidance can be changed.
func TestFindingForms_LoadTheTextAsItIsStored(t *testing.T) {
	const said = `Signs in with password = "sunflower-9" and then reads the list.`
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourcePentest, "pentest-manual", vulnerability.SeverityHigh, said)
	if err != nil {
		t.Fatal(err)
	}
	f.SetTitle(said)
	f.SetDescription(said)
	// The pentest form loads the description with a placeholder for the value,
	// and saving it puts the value back.
	loaded := toUnifiedPentestFindingResponse(f)
	if loaded.Title != said || strings.Contains(loaded.Description, "sunflower-9") {
		t.Errorf("the pentest form loads %q and %q", loaded.Title, loaded.Description)
	}
	saved, err := pentesttext.Restore(f, pentesttext.Text{Description: loaded.Description})
	if err != nil || saved.Description != said {
		t.Errorf("saving what was loaded stores %q, %v", saved.Description, err)
	}
	if got := toFindingResponse(f, codeview.Hidden{}); got.Title == said || got.Description == said {
		t.Error("the finding itself shows the value")
	}

	guidance := &vulnerability.FindingRemediation{PreferredFix: said, AlternativeFixes: []string{said}, VerificationMethod: said, SuccessCriteria: said}
	shown := reflect.ValueOf(*toFindingRemediationResponse(codeview.For(f, codeview.Hidden{}), guidance))
	editable := reflect.TypeFor[UpdateRemediationRequest]()
	for i := range editable.NumField() {
		name := editable.Field(i).Name
		switch got := shown.FieldByName(name).Interface().(type) {
		case string:
			if got != said {
				t.Errorf("%s loads %q", name, got)
			}
		case []string:
			if len(got) != 1 || got[0] != said {
				t.Errorf("%s loads %q", name, got)
			}
		default:
			t.Errorf("%s: not compared", name)
		}
	}
}
