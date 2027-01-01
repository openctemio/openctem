package handler

import (
	"slices"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/codeview"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A finding's code is read through codeview: credentials are masked, and code
// beside a leaked secret is masked as strictly as the secret itself. The stored
// text stays as it is, so these return copies.

func readableLocations(code codeview.Reader, ls []vulnerability.FindingLocation) []vulnerability.FindingLocation {
	out := slices.Clone(ls)
	for i := range out {
		out[i] = code.Location(out[i])
	}
	return out
}

func readableStacks(code codeview.Reader, sts []vulnerability.StackTrace) []vulnerability.StackTrace {
	out := slices.Clone(sts)
	for i := range out {
		out[i].Frames = slices.Clone(out[i].Frames)
		for k, fr := range out[i].Frames {
			if fr.Location != nil {
				l := code.Location(*fr.Location)
				out[i].Frames[k].Location = &l
			}
		}
	}
	return out
}

func readableAttachments(code codeview.Reader, as []vulnerability.Attachment) []vulnerability.Attachment {
	out := slices.Clone(as)
	for i := range out {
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
