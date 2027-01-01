package aievidence

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A record that names a file and holds no lines of it carries what the tool
// wrote, which can quote them.
func TestCode_FileRecordWithoutLinesIsReadAsCode(t *testing.T) {
	const value = "Winter-Rain-26" // made up
	f := finding(t, vulnerability.FindingSourceSAST)
	f.SetLocation("app/sync.py", 7, 7, 0, 0)
	rec := evidencedom.ForAI{Items: records(&evidencedom.Item{Kind: evidencedom.KindFileExcerpt,
		Text: `client.login("svc_report", "` + value + `")`, File: &evidencedom.File{Path: "app/sync.py"}})}
	findings := []*vulnerability.Finding{f}
	secret := codeview.Place{AssetID: f.AssetID(), Path: "app/sync.py", Start: 7, End: 7}
	leaks, err := codeview.Load(context.Background(), codeviewtest.Places{List: []codeview.Place{secret}}, findings)
	if err != nil {
		t.Fatal(err)
	}
	e := compose(f, rec, aipolicy.ClassRestricted, nil, false, leaks)
	for _, p := range e.Parts {
		if strings.Contains(p.Text, value) {
			t.Errorf("%s: %q", p.Field, p.Text)
		}
	}
	if composeSeen(t, f, rec, aipolicy.ClassRestricted, nil, false).text(aipolicy.FieldFindingOutput) == "" {
		t.Error("without a reported secret the output does not go either")
	}
}
