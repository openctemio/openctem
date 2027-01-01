package handler

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

// The result guard. Everything an MCP tool or prompt returns is read by an
// AI model that may also hold tools able to send data out, and much of it is
// text an attacker can influence (scanner titles, banners, imported reports).
// The guard runs at the one choke point every result passes (untrustedResult,
// dataMessage and the final tool-result step), so a new tool cannot forget it:
//
//   - hidden text is removed (bidi controls, zero-width characters, Unicode tag
//     characters, C0/C1 controls), so the model reads what a person would see;
//   - secrets are redacted (keys, tokens, private key blocks, password=...),
//     and so is the value of a field whose name says it holds one;
//   - every string is capped by field kind, and a cut field ends with "…";
//   - the whole result is capped, so a large tenant cannot flood the context.

// Caps by field kind. Titles and names are one line; narrative fields (the
// pentest write-up) are long; everything else is short.
const (
	mcpMaxTitleRunes = safetext.MaxTitleRunes       // 240
	mcpMaxLongRunes  = safetext.MaxDescriptionRunes // 16000
	mcpMaxShortRunes = safetext.MaxInlineRunes      // 1024

	// mcpMaxResultBytes caps one serialized result or prompt data message.
	mcpMaxResultBytes = 256 * 1024
)

// mcpResultTooLargeMessage is the typed error for a result over the cap.
const mcpResultTooLargeMessage = "the result is too large to return; ask for fewer items (a smaller limit or a narrower filter)"

// mcpLongFields are the narrative fields allowed the long cap.
var mcpLongFields = map[string]bool{
	"description": true, "steps_to_reproduce": true, "business_impact": true,
	"technical_impact": true, "remediation_guidance": true, "notes": true,
	"reason": true, "content": true, "body": true, "template": true,
	// The details of a finding; their builder has its own, smaller limits.
	"advice": true, "closing_note": true, detailFieldRequest: true, detailFieldResponse: true, detailFieldOutput: true, detailFieldPackage: true, detailFieldCode: true,
}

// mcpTitleFields are one-line names and titles.
var mcpTitleFields = map[string]bool{
	"title": true, "name": true, "finding_title": true, "rule_name": true,
}

func mcpFieldCap(key string) int {
	switch {
	case mcpTitleFields[key]:
		return mcpMaxTitleRunes
	case mcpLongFields[key]:
		return mcpMaxLongRunes
	}
	return mcpMaxShortRunes
}

// guardString cleans, redacts and caps one string.
func guardString(s string, limit int) string {
	seen, _ := safetext.CleanForModel(s)
	return safetext.Truncate(safetext.RedactSecrets(seen), limit)
}

// guardUntrusted returns v with every string cleaned, redacted and capped.
// The payload is round-tripped through JSON so any Go type (structs, typed
// slices) is walked the way the client will see it. A value that cannot be
// marshaled is returned unchanged: the caller's own marshal then fails the
// call, nothing unguarded is ever sent.
func guardUntrusted(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return v
	}
	return guardWalk(generic, "", false)
}

// guardWalk guards v, the value of the field key. secret: v is inside a field
// whose name says it holds a secret (safetext.SecretField).
func guardWalk(v any, key string, secret bool) any {
	own, below := safetext.SecretField(key)
	switch t := v.(type) {
	case string:
		if secret || own {
			t = safetext.RedactField(t)
		}
		return guardString(t, mcpFieldCap(strings.ToLower(key)))
	case json.Number:
		// "tokens" is a count, "password" with a number is not.
		if own && !strings.HasSuffix(strings.ToLower(key), "s") {
			return safetext.RedactionPlaceholder
		}
	case []any:
		for i := range t {
			t[i] = guardWalk(t[i], key, secret)
		}
		return t
	case map[string]any:
		// {"name": "DB_PASSWORD", "value": ...}: the name stands beside the value.
		pair := false
		for _, k := range []string{"name", "key"} {
			name, _ := t[k].(string)
			is, _ := safetext.SecretField(name)
			pair = pair || is
		}
		// A key can come from a scanner too (the names in imported metadata).
		return safetext.MapKeys(t, func(k string) string {
			seen, _ := safetext.CleanForModel(k)
			return safetext.SingleLine(safetext.RedactSecrets(seen), mcpMaxTitleRunes)
		}, func(k string, val any) any {
			field := k
			// The lines around a finding have their builder's limit, not the
			// short one.
			if (key == detailFieldAround || key == detailFieldCode) && k == detailFieldText ||
				key == detailFieldFlow && k == "steps" {
				field = detailFieldCode
			}
			return guardWalk(val, field, secret || below || pair && k == "value")
		})
	}
	return v
}
