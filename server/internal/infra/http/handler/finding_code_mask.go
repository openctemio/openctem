package handler

import (
	"slices"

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

// readableEvidence masks the code of a file excerpt; other evidence has its
// own masking, with values a person may reveal.
func readableEvidence(it evidencedom.Item) evidencedom.Item {
	if it.File != nil {
		f := *it.File
		f.Snippet = codesecret.Mask(f.Snippet, f.Path)
		it.File = &f
	}
	return it
}
