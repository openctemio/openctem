package handler

import (
	"slices"
	"strings"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/codeview"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// A finding's code is read through codeview: credentials are masked, and code
// beside a leaked secret is masked as strictly as the secret itself. The stored
// text stays as it is, so these return copies.

// readableWords is what a scanner says about a finding (its message, its advice)
// as a reader may see it: the same redactor as tickets, notices and models.
func readableWords(s string) string { return safetext.RedactSecrets(s) }

func readableWordList(list []string) []string {
	out := slices.Clone(list)
	for i := range out {
		out[i] = readableWords(out[i])
	}
	return out
}

// readableFields is the same for the texts in a map of a scanner's own fields.
// m is not changed.
func readableFields(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = readableField(k, v)
	}
	return out
}

func readableField(name string, v any) any {
	switch x := v.(type) {
	case string:
		return readableExtra(name, x)
	case []string:
		out := slices.Clone(x)
		for i := range out {
			out[i] = readableExtra(name, out[i])
		}
		return out
	case []any:
		out := slices.Clone(x)
		for i := range out {
			out[i] = readableField(name, out[i])
		}
		return out
	case map[string]any:
		return readableFields(x)
	}
	return v
}

// readableExtra is one text of a scanner's own field; the name of the field can
// say that its value is a secret.
func readableExtra(name, s string) string {
	label := name + ": "
	if seen, ok := strings.CutPrefix(readableWords(label+s), label); ok {
		return seen
	}
	return readableWords(s)
}

func readableLocations(code codeview.Reader, ls []vulnerability.FindingLocation) []vulnerability.FindingLocation {
	out := slices.Clone(ls)
	for i := range out {
		out[i] = code.Location(out[i])
		out[i].Message = readableWords(out[i].Message)
	}
	return out
}

func readableStacks(code codeview.Reader, sts []vulnerability.StackTrace) []vulnerability.StackTrace {
	out := slices.Clone(sts)
	for i := range out {
		out[i].Message = readableWords(out[i].Message)
		out[i].Frames = slices.Clone(out[i].Frames)
		for k, fr := range out[i].Frames {
			if fr.Location != nil {
				l := code.Location(*fr.Location)
				l.Message = readableWords(l.Message)
				out[i].Frames[k].Location = &l
			}
		}
	}
	return out
}

func readableAttachments(code codeview.Reader, as []vulnerability.Attachment) []vulnerability.Attachment {
	out := slices.Clone(as)
	for i := range out {
		out[i].Description = readableWords(out[i].Description)
		out[i].Regions = readableLocations(code, out[i].Regions)
	}
	return out
}

// isSecretFinding: the source or the type alone makes a finding a secret, as
// where its text leaves in a ticket.
func isSecretFinding(f *vulnerability.Finding) bool {
	return f.Source() == vulnerability.FindingSourceSecret || f.FindingType() == vulnerability.FindingTypeSecret
}

// hideOtherSecretCode hides, in an answer about a secret finding, every secret
// in the code beside its own lines. Ingest does the same; reading does not rely
// on it.
func hideOtherSecretCode(resp *FindingResponse) {
	location := func(l *vulnerability.FindingLocation) {
		l.Snippet, l.ContextSnippet = ctis.SecretLines(l.Snippet), ctis.SecretLines(l.ContextSnippet)
	}
	for i := range resp.RelatedLocations {
		location(&resp.RelatedLocations[i])
	}
	for _, st := range resp.Stacks {
		for _, fr := range st.Frames {
			if fr.Location != nil {
				location(fr.Location)
			}
		}
	}
	for _, a := range resp.Attachments {
		for i := range a.Regions {
			location(&a.Regions[i])
		}
	}
}

// readableDataFlow is a finding's data flow for a reader; a secret finding's
// has its code and words hidden like the lines around the secret.
func readableDataFlow(f *vulnerability.Finding, hidden codeview.Hidden) *DataFlowResponse {
	resp := convertDataFlowsToResponse(codeview.For(f, hidden), f.DataFlows())
	if resp == nil || !isSecretFinding(f) {
		return resp
	}
	location := func(l *DataFlowLocationResponse) {
		l.Snippet, l.ContextSnippet = ctis.SecretLines(l.Snippet), ctis.SecretLines(l.ContextSnippet)
		l.Label, l.Message = ctis.SecretLines(l.Label), ctis.SecretLines(l.Message)
	}
	for _, group := range [][]DataFlowLocationResponse{resp.Sources, resp.Intermediates, resp.Sinks, resp.Sanitizers} {
		for i := range group {
			location(&group[i])
		}
	}
	for i := range resp.Traces {
		tr := &resp.Traces[i]
		tr.Message = ctis.SecretLines(tr.Message)
		for k := range tr.Steps {
			st := &tr.Steps[k]
			st.Label, st.Message = ctis.SecretLines(st.Label), ctis.SecretLines(st.Message)
			if st.Location != nil {
				location(st.Location)
			}
		}
	}
	return resp
}

// readableEvidence hides what the masking on receipt left in a stored item
// (evidencedom.Shown) and reads the code in it as the code of f. Without f no
// code goes out. sum is the hash of the item that is returned.
func readableEvidence(it evidencedom.Item, f *vulnerability.Finding, hidden codeview.Hidden) (out evidencedom.Item, sum string) {
	it = evidencedom.Shown(it)
	var code codeview.Reader
	if f != nil {
		code = codeview.For(f, hidden)
	}
	if it.File != nil {
		file := *it.File
		file.Snippet = code.Text(file.Path, file.StartLine, file.Snippet)
		it.File = &file
	}
	// The output of a tool over a file can quote its lines.
	if f == nil || f.FilePath() != "" {
		it.Text = code.Text("", 0, it.Text)
		it.Command = code.Text("", 0, it.Command)
		extracted := slices.Clone(it.Extracted)
		for i, x := range extracted {
			extracted[i] = code.Text("", 0, x)
		}
		it.Extracted = extracted
	}
	return evidencedom.ReadableItem(it)
}
