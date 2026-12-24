package ingest

import (
	"slices"
	"strings"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/codesecret"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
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
		ctis.RedactSecretFinding(f)
		if preview != "" && f.Secret != nil {
			f.Secret.MaskedValue = preview
		}
		if f.Type != ctis.FindingTypeSecret {
			redactCodeSecrets(f)
		}
		f.Type = typ
	}
}

// maskCode masks received code: all of the shared rules, then codesecret.Mask.
func maskCode(code, file string) string {
	return codesecret.Mask(ctis.RedactCodeSecrets(code), file)
}

// redactCodeSecrets masks credentials in the code a non-secret finding
// quotes (its snippet and context, its related locations, stack frames,
// attachments and data flow steps), with or without quotes around the value
// (codesecret.Mask): a SAST or IaC finding shows a line of the scanned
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
			if h := vulnerability.SnippetHash(l.Snippet); h != "" && l.Snippet != vulnerability.SemgrepRequiresLogin && f.PartialFingerprints[partialSnippetHash] == "" {
				if f.PartialFingerprints == nil {
					f.PartialFingerprints = map[string]string{}
				}
				f.PartialFingerprints[partialSnippetHash] = h
			}
			l.Snippet = masked
		}
		l.ContextSnippet = maskCode(l.ContextSnippet, l.Path)
	}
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
			l.Snippet = maskCode(l.Snippet, l.Path)
			l.ContextSnippet = maskCode(l.ContextSnippet, l.Path)
		}
	}
	if df := f.DataFlow; df != nil {
		for _, steps := range [][]ctis.DataFlowLocation{df.Sources, df.Intermediates, df.Sanitizers, df.Sinks} {
			for i := range steps {
				steps[i].Content = maskCode(steps[i].Content, steps[i].Path)
				steps[i].ContextSnippet = maskCode(steps[i].ContextSnippet, steps[i].Path)
			}
		}
	}
}

// isProducerPreview reports whether v is a preview in the form a producer
// makes: one "…" and at most 8 visible characters, with something visible.
func isProducerPreview(v string) bool {
	t := strings.TrimSpace(v)
	return strings.Count(t, "…") == 1 && vulnerability.IsSecretPreviewSafe(t) && !vulnerability.IsSecretMaskOnly(t)
}
