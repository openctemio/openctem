package handler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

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
		"finding":   toFindingResponse(f),
		"flow step": buildLocationResponse(vulnerability.DataFlowStep{Location: &loc}),
		"sources": toFindingSourcesResponse([]vulnerability.SourceRecord{{
			Values: vulnerability.SourceRecordValues{Snippet: line}}}, true),
		"evidence": toEvidenceItemResponse(&evidencedom.Record{ID: shared.NewID(), Kind: evidencedom.KindFileExcerpt,
			Item: evidencedom.Item{Kind: evidencedom.KindFileExcerpt, File: &evidencedom.File{Path: loc.Path, Snippet: line}}}, time.Now()),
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
	if got := toFindingResponse(f); got.ContextSnippet != "MODE=fast\nDB_PASSWORD=********" || got.ContextStartLine != 2 {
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
		resp := toFindingResponse(f)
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

// Every place that takes a finding's code out of the platform masks it. A new
// use of one of these getters masks on the same line, or is listed here with
// the reason it does not leave.
func TestFindingCode_LeavesOnlyMasked(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	getter := regexp.MustCompile(`\.(?:Snippet|ContextSnippet|RelatedLocations|Stacks|Attachments)\(\)`)
	masked := regexp.MustCompile(`codesecret\.Mask\(|readable[A-Z]`)
	stays := map[string]string{
		"internal/infra/postgres/finding_repository.go":     "writes it to the database",
		"internal/app/ingest/processor_findings.go":         "checks it before it is stored",
		"pkg/domain/vulnerability/data_flow.go":             "joins the stored steps; the handler and the ticket section mask them",
		"pkg/domain/vulnerability/finding_source_record.go": "copies it for storage",
		"internal/app/aitriage/check_question.go":           "asks only whether there is some",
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
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			for i, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "//") || !getter.MatchString(line) || strings.HasPrefix(line, "func ") || masked.MatchString(line) {
					continue
				}
				if stays[rel] == "" {
					t.Errorf("%s:%d reads a finding's code without codesecret.Mask", rel, i+1)
				}
				seen[rel] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for rel := range stays {
		if !seen[rel] {
			t.Errorf("%s no longer reads a finding's code: take it off the list", rel)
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
		"internal/infra/postgres/finding_repository.go":                "fills the entity; TestFindingCode_LeavesOnlyMasked holds its getters",
		"internal/infra/postgres/data_flow_repository.go":              "fills the flow; buildLocationResponse masks it",
		"internal/infra/postgres/finding_source_records.go":            "fills the records; toFindingSourcesResponse masks them",
		"internal/infra/postgres/finding_evidence_repository.go":       "fills the evidence; toEvidenceItemResponse masks it",
		"internal/infra/postgres/finding_evidence_for_ai.go":           "fills the evidence for an AI model; itemText of aievidence masks its code",
		"internal/infra/postgres/remediation_suggestion_repository.go": "fix_code; SuggestionService.Members masks it",
		"internal/infra/postgres/finding_correlation_repository.go":    "takes the URL and method of a request, no code",
		"internal/infra/postgres/finding_taint_source.go":              "compares hashes, hands no text out",
		"internal/infra/postgres/finding_line_decisions.go":            "compares the hash in the identity key, hands no text out",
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
				t.Errorf("%s reads %q of a finding: mask it with codesecret.Mask where it leaves, then list the file here", rel, col)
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
