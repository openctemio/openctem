package retest

import (
	"encoding/json"
	"strings"
	"unicode"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Tool-retest verdicts: what a tool's retest handler says about one item
// (sdk-go tool contract, task kind retest). The tool and the sensor runtime
// say "fixed" only for a target the check reached and ran against; the
// runtime downgrades "fixed" to "unverifiable" for a target it did not reach.
const (
	VerdictStillPresent = "still_present"
	VerdictFixed        = "fixed"
	VerdictUnverifiable = "unverifiable"
)

// Retest methods, recorded on the retest's activity.
const (
	// MethodTool: one retest command to the finding's own tool.
	MethodTool = "tool"
	// MethodValidate: the nuclei template re-run plus the reachability probe.
	MethodValidate = "validate"
	// MethodVersion: a version-match finding re-checked by re-running the
	// fingerprint that read the software version on the asset, then
	// evaluating the version seen against the CVE's affected ranges
	// (docs/architecture/finding-retest-strategy.md).
	MethodVersion = "version"
)

// maxVerdictDetail caps the tool's detail kept in the retest reason.
const maxVerdictDetail = 300

// maxVerdicts bounds how many verdicts are read from one result.
const maxVerdicts = 100

type toolVerdict struct {
	Ref            string          `json:"ref"`
	Verdict        string          `json:"verdict"`
	Detail         string          `json:"detail"`
	Code           string          `json:"code"`
	Evidence       json.RawMessage `json:"evidence"`
	TemplateDigest string          `json:"template_digest"`
	Requests       json.RawMessage `json:"requests"`
}

type toolRetestResult struct {
	Verdicts []toolVerdict `json:"verdicts"`
}

// ToolResult is what a tool's retest reported about one finding.
type ToolResult struct {
	Verdict Verdict
	// Evidence is what the re-run sent and received (at most
	// evidence.MaxItemsPerRetest items), "" digest when not reported.
	Evidence       []evidence.Item
	TemplateDigest string
}

// DecideToolVerdict reads the verdict for findingID from a completed retest
// command's result and decides the outcome. The result is the usual command
// result: the verdicts sit at metadata.retest.verdicts (the SDK command
// poller) or at retest.verdicts (a client completing directly).
//
// Everything unclear fails closed to inconclusive: no result, unreadable
// JSON, no verdict for this finding (a verdict for any other ref is ignored:
// a sensor can only speak about the finding it was sent), an unknown verdict,
// or "unverifiable". A "fixed" verdict is only a confirmed fix when its
// evidence proves the finding's endpoint was requested and answered
// (decideNotMatched); a bare "fixed" is "not reproduced".
//
// A run that did not finish by itself (command.RunStopped: a non-zero exit, a
// kill, a sensor stop) never proves a fix: a "fixed" or "not reproduced"
// verdict from it is inconclusive. A match it reports still stands.
func DecideToolVerdict(raw json.RawMessage, findingID, matchedAt string, cls ...Class) ToolResult {
	out := decideToolVerdict(raw, findingID, matchedAt, cls...)
	out.Verdict = GuardStopped(out.Verdict, raw)
	return out
}

// GuardStopped turns a verdict that would close or clear a finding
// (confirmed fixed, not reproduced) inconclusive when the run's result says
// it stopped before it finished.
func GuardStopped(v Verdict, raw json.RawMessage) Verdict {
	if v.Outcome != OutcomeConfirmedFixed && v.Outcome != OutcomeNotReproduced {
		return v
	}
	if stopped, _ := command.RunStopped(raw); stopped {
		return inconclusive(ReasonError, "the check's run did not finish (non-zero exit or stopped); a fix is not proven")
	}
	return v
}

func decideToolVerdict(raw json.RawMessage, findingID, matchedAt string, cls ...Class) ToolResult {
	if len(raw) == 0 {
		return ToolResult{Verdict: inconclusive(ReasonNoResult, "the tool reported no result")}
	}
	var res struct {
		Retest   *toolRetestResult `json:"retest"`
		Metadata struct {
			Retest *toolRetestResult `json:"retest"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return ToolResult{Verdict: inconclusive(ReasonError, "the tool's result could not be read")}
	}
	r := res.Metadata.Retest
	if r == nil {
		r = res.Retest
	}
	if r == nil {
		return ToolResult{Verdict: inconclusive(ReasonNoResult, "the tool reported no retest verdict")}
	}
	for i, v := range r.Verdicts {
		if i >= maxVerdicts {
			break
		}
		if !strings.EqualFold(strings.TrimSpace(v.Ref), findingID) {
			continue
		}
		out := ToolResult{
			Evidence:       evidence.DecodeList(v.Evidence, evidence.MaxItemsPerRetest),
			TemplateDigest: vulnerability.SanitizeTemplateDigest(v.TemplateDigest),
		}
		detail := evidence.RedactText(CleanDetail(v.Detail))
		switch strings.ToLower(strings.TrimSpace(v.Verdict)) {
		case VerdictStillPresent, VerdictFixed:
			// Per-request results (a check that probes several paths) say
			// what the finding's own endpoint did.
			if rv, ok := DecideByRequests(DecodeRequests(v.Requests), matchedAt, normalized(out.Evidence), firstClass(cls)); ok {
				if strings.EqualFold(strings.TrimSpace(v.Verdict), VerdictStillPresent) && !rv.Outcome.matchedSomewhere() {
					// A tool that says it saw the issue while no request
					// line matched contradicts itself: never a fix.
					rv = inconclusive(ReasonError, "the tool reported a match, but none of its requests matched")
				}
				out.Verdict = rv
				break
			}
			if strings.EqualFold(strings.TrimSpace(v.Verdict), VerdictFixed) {
				out.Verdict = decideNotMatched(AnalyzeAttempt(normalized(out.Evidence), matchedAt), matchedAt, true, "", firstClass(cls))
				break
			}
			out.Verdict = Verdict{Outcome: OutcomeStillVulnerable, Code: ReasonMatched,
				Reason: nonEmpty(detail, "the tool's check found the issue again")}
		case VerdictUnverifiable:
			// The tool could not run the check (template not available,
			// tool error, target not connectable): a gap of the tool, not
			// a finding about the target, so never "unreachable".
			out.Verdict = unverifiableVerdict(v.Code, detail)
		default:
			out.Verdict = inconclusive(ReasonError, "the tool reported an unknown verdict")
		}
		return out
	}
	return ToolResult{Verdict: inconclusive(ReasonNoResult, "the tool reported no verdict for this finding")}
}

// unverifiableVerdict maps the reason code a sensor gives an unverifiable
// item (sdk-go tool.VerdictCode) to the retest's reason code. The sensor's
// code is a closed set and never decides anything beyond the label: an
// unknown or missing code (an older sensor) is a plain tool error, and the
// verdict stays inconclusive whatever the code says.
func unverifiableVerdict(code, detail string) Verdict {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "template_not_found":
		return inconclusive(ReasonTemplateNotFound, nonEmpty(detail, "the check is not installed on the sensor"))
	case "excluded_by_policy":
		return inconclusive(ReasonExcludedByPolicy, nonEmpty(detail, "the sensor's safety policy does not run this check"))
	case "no_verdict":
		return inconclusive(ReasonNoVerdict, nonEmpty(detail, "the tool ended without a verdict for this item"))
	case "not_sent":
		return inconclusive(ReasonNotSent, nonEmpty(detail, "the sensor could not send the check"))
	case "target_unreachable":
		return inconclusive(ReasonUnreachable, nonEmpty(detail, "the sensor could not connect to the target"))
	case "egress_refused":
		return inconclusive(ReasonBlocked, nonEmpty(detail, "the sensor's network confinement refused the target"))
	}
	return inconclusive(ReasonError, "the tool could not run this check: "+nonEmpty(detail, "no reason given"))
}

// normalized applies the evidence caps before the items are read.
func normalized(items []evidence.Item) []evidence.Item {
	out := make([]evidence.Item, 0, len(items))
	for _, it := range items {
		if n, ok := evidence.Normalize(it); ok {
			out = append(out, n)
		}
	}
	return out
}

// CleanDetail flattens a sensor-written detail to one line of printable text
// without control or bidirectional-override characters, capped.
func CleanDetail(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteRune(' ')
		case unicode.IsControl(r), unicode.Is(unicode.Bidi_Control, r), r == unicode.ReplacementChar:
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if len(out) > maxVerdictDetail {
		cut := maxVerdictDetail
		for cut > 0 && !utf8Start(out[cut]) {
			cut--
		}
		out = out[:cut]
	}
	return out
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }
