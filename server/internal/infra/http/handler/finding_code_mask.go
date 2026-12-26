package handler

import (
	"slices"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/codesecret"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A finding's code is masked when it is read (codesecret.Mask), whatever wrote
// it. The stored text stays as it is, so these return copies.

func readableLocation(l vulnerability.FindingLocation) vulnerability.FindingLocation {
	l.Snippet = codesecret.Mask(l.Snippet, l.Path)
	l.ContextSnippet = codesecret.Mask(l.ContextSnippet, l.Path)
	return l
}

func readableLocations(ls []vulnerability.FindingLocation) []vulnerability.FindingLocation {
	out := slices.Clone(ls)
	for i := range out {
		out[i] = readableLocation(out[i])
	}
	return out
}

func readableStacks(sts []vulnerability.StackTrace) []vulnerability.StackTrace {
	out := slices.Clone(sts)
	for i := range out {
		out[i].Frames = slices.Clone(out[i].Frames)
		for k, fr := range out[i].Frames {
			if fr.Location != nil {
				l := readableLocation(*fr.Location)
				out[i].Frames[k].Location = &l
			}
		}
	}
	return out
}

func readableAttachments(as []vulnerability.Attachment) []vulnerability.Attachment {
	out := slices.Clone(as)
	for i := range out {
		out[i].Regions = readableLocations(out[i].Regions)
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
func readableDataFlow(f *vulnerability.Finding) *DataFlowResponse {
	resp := convertDataFlowsToResponse(f.DataFlows())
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
// (evidencedom.Shown) and masks the code of a file excerpt. sum is the hash of
// the item that is returned.
func readableEvidence(it evidencedom.Item) (out evidencedom.Item, sum string) {
	it = evidencedom.Shown(it)
	if it.File != nil {
		f := *it.File
		f.Snippet = codesecret.Mask(f.Snippet, f.Path)
		it.File = &f
	}
	return evidencedom.ReadableItem(it)
}
