package postgres

import (
	"maps"
	"slices"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/ingest"
)

// What a scan really did (docs/architecture/ci-runner-identity.md, "What a
// scan did"). Four readers share this rule: coverage from pipelines, coverage
// from sensor scans, the gate's expected scans, and the clearing of a failure
// carried from an earlier attempt. "Its tool could do it" is never an answer.
//
// A label is one entry of ci_runs.tools (cirun.ToolLabel): the tool, the
// sources its reports were filed under, and whether every report stated its
// technique ("stated").
//
//   - stated: the sources are what the tool did, all of it.
//   - not stated: the sources are a guess from the tool's name. A tool of one
//     kind did that kind; of a tool of several kinds nothing is known.

// ciToolKindsCTE lists the kinds each catalogue tool can do, by lower-case
// name: the platform's tools and those of tenant $1. The container kind is
// listed too: a tool of images and dependencies does more than one.
const ciToolKindsCTE = `tool_kinds AS MATERIALIZED (
			SELECT lower(tt.name) AS name, array_agg(DISTINCT c.kind) AS kinds
			FROM tools tt CROSS JOIN LATERAL unnest(tt.capabilities) AS c(kind)
			WHERE (tt.tenant_id IS NULL OR tt.tenant_id = $1)
				AND c.kind IN ('sast', 'sca', 'secrets', 'iac', 'container')
			GROUP BY 1
		)`

// ciLabelStatedSQL is true when the label's sources are what the tool said it
// did. Labels from before the mark existed: without a stated technique trivy
// and grype were always filed under "container" as well, so a label of theirs
// without it was stated. Of any other tool only the mark counts.
func ciLabelStatedSQL(label string) string {
	sources := `COALESCE(` + label + `->'sources', '[]'::jsonb)`
	return `(COALESCE((` + label + `->>'stated')::boolean, false)
			OR (lower(` + label + `->>'name') IN ('trivy', 'grype') AND ` + sources + ` <> '[]'::jsonb AND NOT ` + sources + ` ? 'container'))`
}

// ciKindDoneSQL is true when the label shows that its tool did the kind.
func ciKindDoneSQL(label, kinds, kind string) string {
	return `CASE WHEN ` + ciLabelStatedSQL(label) + `
			THEN COALESCE(` + label + `->'sources', '[]'::jsonb) ? (CASE ` + kind + ` WHEN 'secrets' THEN 'secret' ELSE ` + kind + ` END)
			ELSE COALESCE(` + kinds + ` = ARRAY[` + kind + `]::text[], false) END`
}

// ciKindUnknownSQL is true when the tool can do the kind among others and did
// not say what it did.
func ciKindUnknownSQL(label, kinds, kind string) string {
	return `(NOT ` + ciLabelStatedSQL(label) + ` AND COALESCE(cardinality(` + kinds + `) > 1 AND ` + kind + ` = ANY(` + kinds + `), false))`
}

// reportLabelSQL is the label of a sensor's report, from its stored header:
// the capability of the task it ran, else the one technique its tool names,
// both by the tables ingest files findings with (capabilityCase,
// techniqueCase). Neither, or one ingest does not know: not stated.
func reportLabelSQL(header, tool string) string {
	capability := `split_part(COALESCE(` + header + `->'metadata'->'extensions'->'io.openctem'->>'capability', ''), '@', 1)`
	techniques := header + `->'tool'->'techniques'`
	return `(SELECT jsonb_build_object('name', ` + tool + `, 'stated', s.source IS NOT NULL,
				'sources', CASE WHEN s.source IS NULL THEN '[]'::jsonb ELSE jsonb_build_array(s.source) END)
			FROM (SELECT COALESCE(CASE ` + capability + capabilityCase + ` END,
				CASE WHEN jsonb_typeof(` + techniques + `) = 'array' AND jsonb_array_length(` + techniques + `) = 1
					THEN CASE ` + techniques + `->>0` + techniqueCase + ` END END) AS source) s)`
}

var (
	capabilityCase = sourceCases(ingest.CapabilitySources())
	techniqueCase  = sourceCases(ingest.TechniqueSources())
)

// sourceCases writes a table of ingest as the WHEN branches of a CASE. The
// table is part of the program, never input.
func sourceCases(table map[string]string) string {
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(table)) {
		b.WriteString(` WHEN ` + pq.QuoteLiteral(k) + ` THEN ` + pq.QuoteLiteral(table[k]))
	}
	return b.String()
}
