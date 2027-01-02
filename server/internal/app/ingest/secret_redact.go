package ingest

import (
	"slices"
	"strings"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/codesecret"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const (
	// maxSecretLines is the largest text of lines around one secret, in bytes.
	maxSecretLines = 8 << 10
	// maxSecretLinesPerReport bounds the work on one report, once for the
	// lines, once for the matches and once for the other code: past it a text
	// is left out, never kept unread. None uses up the room of another.
	maxSecretLinesPerReport = 4 << 20
)

// keyRawSecrets runs before redactReportSecrets. It drops every
// partial-fingerprint key only the server writes (composite/*, sensor/*,
// server/*) from each finding, and, for a secret whose masked_value is not
// masked (the producer sent the raw value), records the server's keyed
// per-tenant hash of that value under partialServerSecretHMAC. The finding
// is then keyed on the secret, not on the mask the redaction leaves; the
// raw value itself is never kept.
func (p *FindingProcessor) keyRawSecrets(tenantID shared.ID, report *ctis.Report) {
	if report == nil {
		return
	}
	for i := range report.Findings {
		f := &report.Findings[i]
		for k := range f.PartialFingerprints {
			if vulnerability.IsServerPartialFingerprintKey(k) {
				delete(f.PartialFingerprints, k)
			}
		}
		if f.Secret == nil || looksMasked(f.Secret.MaskedValue) {
			continue
		}
		h := p.secretFingerprinter.Fingerprint(tenantID, "raw:v1:"+strings.TrimSpace(f.Secret.MaskedValue))
		if h == "" {
			continue
		}
		if f.PartialFingerprints == nil {
			f.PartialFingerprints = map[string]string{}
		}
		f.PartialFingerprints[partialServerSecretHMAC] = h
	}
}

// looksMasked reports whether a reported secret value is already a mask
// (the same test the CTIS redaction applies): empty, only mask characters,
// a run of them, "redacted", or a producer preview with one "…".
func looksMasked(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" || strings.Trim(t, "*•") == "" {
		return true
	}
	if strings.Contains(t, "***") || strings.Contains(t, "•••") || strings.Contains(strings.ToLower(t), "redacted") {
		return true
	}
	// A preview a producer made ("AKIA…MPLE") is a mask too: hashing it as if
	// it were the secret would give every secret with that preview one key.
	return strings.Count(t, "…") == 1 && vulnerability.IsSecretPreviewSafe(t)
}

// redactReportSecrets masks raw secret values in every free-text field of
// every finding of a report, before anything is stored, fingerprinted,
// quarantined or logged.
//
// Producers mask a secret scanner's match (the CTIS spec says they MUST
// NOT carry it anywhere), but a producer that masked only the snippet left
// the bare secret in the title when the scanner's message repeated it, and
// the platform stored it. This is the receiver's half of the rule, as
// defense in depth: for a secret finding, an unmasked snippet or
// masked_value is taken for the raw secret, and that value and each
// secret-looking word of it are masked in the title, description, message,
// evidence, remediation, tags, properties and fingerprints
// (ctis.RedactSecretFinding; at most the first 4 characters of a secret of
// 16 or more, never more than a quarter). A value already masked is kept,
// so the call is idempotent and a well-behaved producer's output is stored
// unchanged.
//
// A finding counts as a secret finding by its CTIS type, or, when that is
// empty or the generic "vulnerability", by its tool: inferFindingType files
// those as secrets too, and they must not skip the masking.
func redactReportSecrets(report *ctis.Report) {
	if report == nil || len(report.Findings) == 0 {
		return
	}
	secretTool := false
	if report.Tool != nil || reportCapability(report) != "" {
		secretTool = reportFindingSource(report) == vulnerability.FindingSourceSecret
	}
	lineBudget, matchBudget, otherBudget := maxSecretLinesPerReport, maxSecretLinesPerReport, maxSecretLinesPerReport
	var secrets []reportedSecret
	for i := range report.Findings {
		f := &report.Findings[i]
		typ := f.Type
		if secretTool && (typ == "" || typ == ctis.FindingTypeVulnerability) {
			f.Type = ctis.FindingTypeSecret
		}
		// A preview the producer made ("AKIA…MPLE") is already masked, but the
		// CTIS redaction takes anything without a run of mask characters for a
		// raw value and turns it into the word REDACTED. Hold the preview out
		// of the walk and put it back; the receiving finding re-checks it
		// against the secret's length (Finding.SetSecretPreview).
		preview := ""
		if f.Secret != nil && isProducerPreview(f.Secret.MaskedValue) {
			preview, f.Secret.MaskedValue = f.Secret.MaskedValue, "REDACTED"
		}
		lines := takeSecretLines(f)
		ctis.RedactSecretFinding(f)
		lines.putBack(f, &lineBudget, &matchBudget)
		if preview != "" && f.Secret != nil {
			f.Secret.MaskedValue = preview
		}
		if f.Type == ctis.FindingTypeSecret {
			lines.hideOtherCode(f, &otherBudget)
			if l := f.Location; l != nil && l.Path != "" {
				secrets = append(secrets, reportedSecret{f.AssetRef, codeview.Place{Path: vulnerability.NormalizeRepoPath(l.Path), Start: l.StartLine, End: l.EndLine}})
			}
		} else {
			redactCodeSecrets(f)
		}
		f.Type = typ
	}
	hideBesideSecrets(report, secrets, secretTool)
}

// reportedSecret is where a secret finding of one report points.
type reportedSecret struct {
	assetRef string
	place    codeview.Place
}

// hideBesideSecrets hides, in the code the other findings of a report quote,
// the lines a secret finding of the same report points at. Code beside a
// reported secret is hidden line by line.
func hideBesideSecrets(report *ctis.Report, secrets []reportedSecret, secretTool bool) {
	if len(secrets) == 0 {
		return
	}
	byFile := map[string][]reportedSecret{}
	for _, s := range secrets {
		byFile[s.place.Path] = append(byFile[s.place.Path], s)
	}
	for i := range report.Findings {
		f := &report.Findings[i]
		if f.Type == ctis.FindingTypeSecret || secretTool && (f.Type == "" || f.Type == ctis.FindingTypeVulnerability) {
			continue
		}
		hidden := func(code string, file string, first int) string {
			var places []codeview.Place
			for _, s := range byFile[vulnerability.NormalizeRepoPath(file)] {
				if s.assetRef == "" || f.AssetRef == "" || s.assetRef == f.AssetRef {
					places = append(places, s.place)
				}
			}
			return codeview.HideReported(code, first, places)
		}
		own := ""
		if l := f.Location; l != nil {
			own = l.Path
			if masked := hidden(l.Snippet, l.Path, l.StartLine); masked != l.Snippet {
				keepSnippetHash(f, l.Snippet)
				l.Snippet = masked
			}
			l.ContextSnippet = hidden(l.ContextSnippet, l.Path, l.ContextStartLine)
		}
		eachOtherCode(f, func(code *string, file string, first, contextFirst int, context *string) {
			if file == "" {
				file = own
			}
			*code, *context = hidden(*code, file, first), hidden(*context, file, contextFirst)
		})
	}
}

// keepSnippetHash keeps the hash of the code as received before it is changed,
// when the producer sent none: the finding's key is made from it.
func keepSnippetHash(f *ctis.Finding, snippet string) {
	h := vulnerability.SnippetHash(snippet)
	if h == "" || snippet == vulnerability.SemgrepRequiresLogin || f.PartialFingerprints[partialSnippetHash] != "" {
		return
	}
	if f.PartialFingerprints == nil {
		f.PartialFingerprints = map[string]string{}
	}
	f.PartialFingerprints[partialSnippetHash] = h
}

// maskCode masks received code: all of the shared rules, then
// codesecret.Received.
func maskCode(code, file string) string {
	return codesecret.Received(ctis.RedactCodeSecrets(code), file)
}

// redactCodeSecrets masks credentials in the code a non-secret finding
// quotes (its snippet and context, its related locations, stack frames,
// attachments and data flow steps), with or without quotes around the value
// (codesecret.Received): a SAST or IaC finding shows a line of the scanned
// source, and a password or token on that line is not what it is about. Producers mask it
// already (ctis importer and codesnippet); this is the receiver's half, for
// reports from any producer.
//
// The finding's SAST key is the hash of its code: when masking changes the
// snippet and the producer sent no snippetHash/v1, the hash of the snippet as
// received is kept there first, so the key does not move.
func redactCodeSecrets(f *ctis.Finding) {
	if l := f.Location; l != nil {
		if masked := maskCode(l.Snippet, l.Path); masked != l.Snippet {
			keepSnippetHash(f, l.Snippet)
			l.Snippet = masked
		}
		l.ContextSnippet = maskCode(l.ContextSnippet, l.Path)
	}
	eachOtherCode(f, func(code *string, file string, _, _ int, context *string) {
		*code, *context = maskCode(*code, file), maskCode(*context, file)
	})
}

// eachOtherCode calls do for every piece of code a finding quotes beside its
// own location, with the file it is from and the lines the code and its
// context start at: related locations, stack frames, attachments and data flow
// steps.
func eachOtherCode(f *ctis.Finding, do func(code *string, file string, first, contextFirst int, context *string)) {
	others := slices.Clone(f.RelatedLocations)
	for _, s := range f.Stacks {
		if s == nil {
			continue
		}
		for _, fr := range s.Frames {
			if fr != nil {
				others = append(others, fr.Location)
			}
		}
	}
	for _, a := range f.Attachments {
		if a != nil {
			others = append(others, a.Regions...)
		}
	}
	for _, l := range others {
		if l != nil {
			do(&l.Snippet, l.Path, l.StartLine, l.ContextStartLine, &l.ContextSnippet)
		}
	}
	eachFlowStep(f, func(l *ctis.DataFlowLocation) {
		do(&l.Content, l.Path, l.Line, l.ContextStartLine, &l.ContextSnippet)
	})
}

func eachFlowStep(f *ctis.Finding, do func(l *ctis.DataFlowLocation)) {
	if f.DataFlow == nil {
		return
	}
	for _, steps := range [][]ctis.DataFlowLocation{f.DataFlow.Sources, f.DataFlow.Intermediates, f.DataFlow.Sanitizers, f.DataFlow.Sinks} {
		for i := range steps {
			do(&steps[i])
		}
	}
}

// isProducerPreview reports whether v is a preview in the form a producer
// makes: one "…" and at most 8 visible characters, with something visible.
func isProducerPreview(v string) bool {
	t := strings.TrimSpace(v)
	return strings.Count(t, "…") == 1 && vulnerability.IsSecretPreviewSafe(t) && !vulnerability.IsSecretMaskOnly(t)
}

// heldLines are the lines around a secret while the rest of its finding is
// masked: that walk masks words of the match wherever they stand, and would
// change names in lines a producer hid well.
type heldLines struct {
	text  string
	known []string
}

// takeSecretLines takes the lines out of a secret finding, with the raw values
// the report itself gives away.
func takeSecretLines(f *ctis.Finding) *heldLines {
	if f.Type != ctis.FindingTypeSecret {
		return nil
	}
	h := &heldLines{}
	if f.Secret != nil && !looksMasked(f.Secret.MaskedValue) {
		h.known = append(h.known, f.Secret.MaskedValue)
	}
	if l := f.Location; l != nil {
		if !looksMasked(l.Snippet) {
			h.known = append(h.known, l.Snippet)
		}
		h.text, l.ContextSnippet = l.ContextSnippet, ""
	}
	return h
}

// putBack hides every secret in the match and the lines
// (docs/specs/secret-finding-lines.md R12) and makes the state of the lines
// agree with them. Lines that are too long, or past the budget of the report,
// are left out: nothing is kept that was not read.
func (h *heldLines) putBack(f *ctis.Finding, lineBudget, matchBudget *int) {
	if h == nil {
		return
	}
	hide := func(text string, budget *int) string {
		if len(text) > *budget {
			return ""
		}
		*budget -= len(text)
		return hideSecretLines(text, h.known...)
	}
	facts, err := f.SecretFacts()
	if err != nil {
		f.Extensions.Set(ctis.OpenCTEMNamespace, ctis.SecretFactsKey, nil)
	}
	if l := f.Location; l != nil {
		if s := l.Snippet; s != "" {
			if l.Snippet = hide(s, matchBudget); l.Snippet == "" {
				l.Snippet = secretSnippetPlaceholder
			}
		}
		if facts == nil || facts.Lines == "" || facts.Lines == ctis.SecretLinesAround || facts.Lines == ctis.SecretLinesWholeFile {
			l.ContextSnippet = hide(h.text, lineBudget)
		}
		if l.ContextSnippet == "" {
			l.ContextStartLine = 0
		}
	}
	if facts != nil && (facts.Lines == ctis.SecretLinesAround || facts.Lines == ctis.SecretLinesWholeFile) &&
		(f.Location == nil || f.Location.ContextSnippet == "") {
		facts.Lines = ctis.SecretLinesUnreadable
		_ = f.SetSecretFacts(*facts) // valid: read back a moment ago
	}
}

// hideOtherCode hides every secret in the code a secret finding quotes beside
// its own lines, and in the words of its data flow (R12). Text that is too
// long, or past the budget of the report, is replaced as a whole.
func (h *heldLines) hideOtherCode(f *ctis.Finding, budget *int) {
	if h == nil {
		return
	}
	hide := func(text *string, file string) {
		if *text == "" {
			return
		}
		hidden := ""
		if len(*text) <= *budget {
			*budget -= len(*text)
			hidden = maskCode(hideSecretLines(*text, h.known...), file)
		}
		if hidden == "" {
			hidden = secretSnippetPlaceholder
		}
		*text = hidden
	}
	eachOtherCode(f, func(code *string, file string, _, _ int, context *string) {
		hide(code, file)
		hide(context, file)
	})
	eachFlowStep(f, func(l *ctis.DataFlowLocation) {
		hide(&l.Label, l.Path)
		hide(&l.Notes, l.Path)
	})
	if f.DataFlow != nil {
		hide(&f.DataFlow.Summary, "")
	}
}

// hideSecretLines hides every secret in text and keeps the rest; a text over
// maxSecretLines is left out.
func hideSecretLines(text string, known ...string) string {
	if len(text) > maxSecretLines {
		return ""
	}
	return ctis.SecretLines(text, known...)
}
