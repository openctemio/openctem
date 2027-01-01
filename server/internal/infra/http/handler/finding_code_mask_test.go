package handler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/codeview"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// SECURITY: every answer that carries a finding's code masks its credentials,
// and the stored finding is not changed by being read.
func TestFindingAnswers_MaskStoredCode(t *testing.T) {
	const pw = "example-value-1"
	line := "DB_PASSWORD=" + pw
	loc := vulnerability.FindingLocation{Path: "deploy/app.env", StartLine: 3, Snippet: line, ContextSnippet: "MODE=fast\n" + line}
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceIaC, "trivy", vulnerability.SeverityHigh, "m")
	if err != nil {
		t.Fatal(err)
	}
	f.SetLocation(loc.Path, 3, 3, 0, 0)
	f.SetSnippet(loc.Snippet)
	f.SetContextSnippet(loc.ContextSnippet)
	f.SetRelatedLocations([]vulnerability.FindingLocation{loc})
	stack := loc
	f.SetStacks([]vulnerability.StackTrace{{Frames: []vulnerability.StackFrame{{Location: &stack}}}})
	f.SetAttachments([]vulnerability.Attachment{{Regions: []vulnerability.FindingLocation{loc}}})

	for name, answer := range map[string]any{
		"finding":   toFindingResponse(f, noSecrets(t, f)),
		"flow step": buildLocationResponse(codeview.For(f, noSecrets(t, f)), vulnerability.DataFlowStep{Location: &loc}),
		"sources": toFindingSourcesResponse([]vulnerability.SourceRecord{{
			Values: vulnerability.SourceRecordValues{Snippet: line}}}, true, codeview.For(f, noSecrets(t, f))),
		"evidence": toEvidenceItemResponse(&evidencedom.Record{ID: shared.NewID(), Kind: evidencedom.KindFileExcerpt,
			Item: evidencedom.Item{Kind: evidencedom.KindFileExcerpt, File: &evidencedom.File{Path: loc.Path, Snippet: line}}}, time.Now(), f, noSecrets(t, f)),
	} {
		b, err := json.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), pw) || !strings.Contains(string(b), "DB_PASSWORD=") {
			t.Errorf("%s: %s", name, b)
		}
	}
	if f.Snippet() != line || f.Stacks()[0].Frames[0].Location.Snippet != line || f.Attachments()[0].Regions[0].Snippet != line {
		t.Fatal("reading changed the stored finding")
	}
}

// SECURITY: what a scanner says about a finding can quote the line it found. The
// answer shows the words with the values hidden, and the stored finding keeps them.
func TestFindingAnswers_MaskWhatTheScannerSays(t *testing.T) {
	const pw = "Winter-Rain-26"
	says := `The call login("app", "` + pw + `") has a fixed password`
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSAST, "semgrep", vulnerability.SeverityHigh, says)
	if err != nil {
		t.Fatal(err)
	}
	f.SetTitle(says)
	f.SetDescription(says)
	f.SetRecommendation(says)
	f.SetMetadata("extra", map[string]any{"said": []any{says}, "db_password": pw})
	loc := vulnerability.FindingLocation{Path: "app/sync.py", StartLine: 3, Message: says}
	f.SetRelatedLocations([]vulnerability.FindingLocation{loc})
	f.SetStacks([]vulnerability.StackTrace{{Message: says, Frames: []vulnerability.StackFrame{{Location: &loc}}}})
	f.SetAttachments([]vulnerability.Attachment{{Description: says, Regions: []vulnerability.FindingLocation{loc}}})
	f.SetRemediation(&vulnerability.FindingRemediation{Recommendation: says, Steps: []string{says}})

	hidden := noSecrets(t, f)
	code := codeview.For(f, hidden)
	answer := toFindingResponse(f, hidden)
	for name, v := range map[string]any{
		"title": answer.Title, "message": answer.Message, "description": answer.Description, "recommendation": answer.Recommendation,
		"remediation": answer.Remediation, "fields": answer.Metadata, "related": answer.RelatedLocations, "stacks": answer.Stacks,
		"attachments": answer.Attachments, "whole": answer,
		"flow step": buildLocationResponse(code, vulnerability.DataFlowStep{Location: &loc}),
		"source": toFindingSourcesResponse([]vulnerability.SourceRecord{{Values: vulnerability.SourceRecordValues{
			Title: says, Message: says, Description: says, Recommendation: says}}}, true, code),
	} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), pw) || !strings.Contains(string(b), "has a fixed password") {
			t.Errorf("%s: %s", name, b)
		}
	}
	if f.Title() != says || f.Message() != says || f.RelatedLocations()[0].Message != says || f.Metadata()["extra"].(map[string]any)["db_password"] != pw {
		t.Fatal("reading changed the stored finding")
	}
}

// The lines around a secret reach the reader when its match was replaced as a whole.
func TestFindingAnswer_SecretLinesBesideAHiddenMatch(t *testing.T) {
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSecret, "betterleaks", vulnerability.SeverityHigh, "m")
	if err != nil {
		t.Fatal(err)
	}
	f.SetFindingType(vulnerability.FindingTypeSecret)
	f.SetLocation("deploy/app.env", 3, 3, 0, 0)
	f.SetSnippet("[redacted secret]")
	f.SetContextSnippet("MODE=fast\nDB_PASSWORD=********")
	f.SetContextStartLine(2)
	f.SetSecretFacts(vulnerability.SecretFacts{Lines: "around"})
	if got := toFindingResponse(f, noSecrets(t, f)); got.ContextSnippet != "MODE=fast\nDB_PASSWORD=********" || got.ContextStartLine != 2 {
		t.Errorf("lines %q from %d", got.ContextSnippet, got.ContextStartLine)
	}
}

// SECURITY: the other code of a secret finding is hidden like its lines when it
// is read, whatever is stored.
func TestFindingAnswer_OtherCodeOfASecret(t *testing.T) {
	const body = "Q0ZHSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAx" // made up
	code := body + "\n-----END RSA PRIVATE KEY-----\nMODE=fast"
	loc := func() *vulnerability.FindingLocation {
		return &vulnerability.FindingLocation{Path: "deploy/app.env", StartLine: 3, Snippet: code, ContextSnippet: code, ContextStartLine: 3}
	}
	for _, source := range []vulnerability.FindingSource{vulnerability.FindingSourceSecret, vulnerability.FindingSourceSAST} {
		f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), source, "tool", vulnerability.SeverityHigh, "m")
		if err != nil {
			t.Fatal(err)
		}
		if source != vulnerability.FindingSourceSecret {
			f.SetFindingType(vulnerability.FindingTypeSecret) // either one makes it a secret
		}
		f.SetRelatedLocations([]vulnerability.FindingLocation{*loc()})
		f.SetStacks([]vulnerability.StackTrace{{Frames: []vulnerability.StackFrame{{Location: loc()}}}})
		f.SetAttachments([]vulnerability.Attachment{{Regions: []vulnerability.FindingLocation{*loc()}}})
		var steps []vulnerability.DataFlowStep
		for _, typ := range []string{vulnerability.LocationTypeSource, vulnerability.LocationTypeIntermediate, vulnerability.LocationTypeSanitizer, vulnerability.LocationTypeSink} {
			steps = append(steps, vulnerability.DataFlowStep{LocationType: typ, Location: loc(), Label: code, Message: code})
		}
		f.SetDataFlows([]vulnerability.DataFlow{{Message: code, Steps: steps}})
		resp := toFindingResponse(f, noSecrets(t, f))
		for part, v := range map[string]any{"related": resp.RelatedLocations, "stacks": resp.Stacks, "attachments": resp.Attachments, "data flow": resp.DataFlow} {
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), body) || !strings.Contains(string(b), "MODE=fast") {
				t.Errorf("%s, %s: %s", source, part, b)
			}
		}
		if f.DataFlows()[0].Steps[0].Location.Snippet != code || f.Stacks()[0].Frames[0].Location.Snippet != code {
			t.Fatal("reading changed the stored finding")
		}
	}
}

// Code that is read straight from the database, past the getters above. A
// file that reads or writes one of these columns is listed with where the
// text goes; a new one is masked where it leaves and added here.
func TestFindingCode_ColumnReadersAreKnown(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	table := regexp.MustCompile(`(?i)\b(?:from|join|update|into)\s+(?:findings|finding_flow_locations|finding_source_records|finding_evidence)\b`)
	column := regexp.MustCompile(`\b(?:snippet|context_snippet|fix_code|related_locations|stacks|evidenceColumns|SELECT content)\b|\bf\.remediation\s*(?:,|::)|` +
		`\b(?:f|fl|findings)\.\*|\b(?:to_jsonb|row_to_json)\((?:f|fl|findings|e)\)`)
	known := map[string]string{
		"internal/infra/postgres/finding_repository.go":                "fills the entity; codeview.TestFindingCode_LeavesOnlyThroughCodeview holds its getters",
		"internal/infra/postgres/data_flow_repository.go":              "fills the flow; buildLocationResponse masks it",
		"internal/infra/postgres/finding_source_records.go":            "fills the records; toFindingSourcesResponse masks them",
		"internal/infra/postgres/finding_evidence_repository.go":       "fills the evidence; toEvidenceItemResponse masks it",
		"internal/infra/postgres/finding_evidence_for_ai.go":           "fills the evidence for an AI model; itemText of aievidence masks its code",
		"internal/infra/postgres/remediation_suggestion_repository.go": "fix_code; SuggestionService.Members masks it",
		"internal/infra/postgres/finding_correlation_repository.go":    "takes the URL and method of a request, no code",
		"internal/infra/postgres/finding_taint_source.go":              "compares hashes, hands no text out",
		"internal/infra/postgres/finding_line_decisions.go":            "compares the hash in the identity key, hands no text out",
		"internal/infra/postgres/component_finding_cond.go":            "decides only whether a fix is known (pkgFixExpr), hands no text out",
		"internal/tools/findingsourcebackfill/main.go":                 "copies it inside the database",
	}
	seen := map[string]bool{}
	for _, dir := range []string{"internal", "pkg", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			var code strings.Builder
			for line := range strings.Lines(string(b)) {
				if !strings.HasPrefix(strings.TrimSpace(line), "//") {
					code.WriteString(line)
				}
			}
			if !table.MatchString(code.String()) {
				return nil
			}
			col := column.FindString(code.String())
			if col == "" {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			seen[rel] = true
			if known[rel] == "" {
				t.Errorf("%s reads %q of a finding: read it through codeview where it leaves, then list the file here", rel, col)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for rel := range known {
		if !seen[rel] {
			t.Errorf("%s no longer reads a finding's code: take it off the list", rel)
		}
	}
}
