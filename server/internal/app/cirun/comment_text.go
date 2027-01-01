package cirun

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

// The words of the check, the merge request comment and the job's markdown
// (docs/specs/ci-gate-reason-lines.md, R14 and on). Every function here gets
// a verdict that already passed publicVerdict when strangers can read it.

// commentLines is how many problems a text lists.
const commentLines = 20

// secretFix is what to do about any secret in the code.
const secretFix = "Fix: revoke it now, then use a new one from your secret store. Deleting the line is not enough."

// problems is a verdict's reasons sorted into what a text writes.
type problems struct {
	must, also, older []cirun.GateReason // the lines listed
	runReasons        []cirun.GateReason // about the run itself
	blocking          int                // problems that fail the check
	total             int                // problems that are new, or fail
	hidden            int                // findings no line shows
	hiddenBlocking    int
	old               bool   // one of the problems was there before
	withheld          bool   // blocking problems a public text leaves out
	notChecked        string // why the change could not be checked
}

func sortProblems(v *Verdict) problems {
	var p problems
	written, cutLines, cutAlso, cut, cutBlocking := 0, 0, 0, 0, 0
	shownBlocking, runBlocking := 0, 0
	for _, r := range v.Reasons {
		switch {
		case r.Code == cirun.ReasonNotShown:
			continue
		case r.Message == withheldPrefix+v.withheldWhy:
			p.withheld = p.withheld || r.Blocks()
			continue
		case !findingReason(r):
			if r.Blocks() {
				runBlocking++
				if p.notChecked == "" {
					p.notChecked = notCheckedWhy(r.Code)
				}
			}
			p.runReasons = append(p.runReasons, r)
			continue
		case r.PreExisting && !r.Blocks() && v.Policy.NewFindingsOnly:
			// Counted with the older problems.
			continue
		}
		if written == commentLines {
			cut += r.Findings()
			if r.Blocks() {
				cutBlocking += r.Findings()
				cutLines++
			} else {
				cutAlso++
			}
			continue
		}
		written++
		p.old = p.old || r.PreExisting
		switch {
		case r.Blocks():
			shownBlocking += r.Findings()
			p.must = append(p.must, r)
		case r.PreExisting:
			p.older = append(p.older, r)
		default:
			p.also = append(p.also, r)
		}
	}
	// What is left of the blocking count once every line is read: a verdict
	// stored before not_shown existed says nothing else.
	beyond := v.Summary.NotShownBlocking
	if !v.public {
		beyond = max(beyond, v.Summary.Blocking-runBlocking-shownBlocking-cutBlocking)
	}
	p.hiddenBlocking = cutBlocking + beyond
	p.hidden = max(v.Summary.NotShown+cut, p.hiddenBlocking)
	p.blocking = len(p.must) + cutLines + beyond
	if p.withheld {
		// The older problems have no lines to count.
		p.blocking = max(v.Summary.Blocking-runBlocking, p.blocking)
	}
	p.total = p.blocking + len(p.also) + cutAlso + max(v.Summary.NotShown-v.Summary.NotShownBlocking, 0)
	return p
}

// count is "1 problem" or "3 problems", with an optional adjective.
func count(n int, adjective string) string {
	if n == 1 {
		return "1 " + adjective + "problem"
	}
	return strconv.Itoa(n) + " " + adjective + "problems"
}

func notCheckedWhy(code string) string {
	switch code {
	case cirun.ReasonScanFailure:
		return "the code scan failed"
	case cirun.ReasonNoResults:
		return "no scan results arrived"
	case cirun.ReasonUploadNotApplied, cirun.ReasonCapabilityFailed:
		return "scan results did not arrive"
	case cirun.ReasonMissingCapability:
		return "an expected scan did not run"
	case cirun.ReasonTooManyFindings:
		return "the scans reported too many problems"
	}
	return "the run is not complete"
}

func checkTitle(v *Verdict) string {
	p := sortProblems(v)
	switch {
	case p.blocking == 0 && p.notChecked != "":
		return "Not checked: " + p.notChecked
	case conclusion(v) == conclusionFailure:
		return count(p.blocking, "") + " must be fixed"
	case p.total > 0:
		return "Passed, " + count(p.total, "") + " to look at"
	}
	return "Passed"
}

// heading is the comment's first words after the product's name.
func (p problems) heading(v *Verdict) string {
	switch {
	case p.total == 0 && p.notChecked != "":
		return "could not check this change: " + p.notChecked
	case p.total == 0 && v.withheld != 0:
		return "nothing must be fixed"
	case p.total == 0:
		return "no new problems"
	case p.withheld:
		return count(p.blocking, "") + " must be fixed"
	}
	adjective := "new "
	if p.old {
		adjective = ""
	}
	must := "none"
	if p.blocking > 0 {
		must = strconv.Itoa(p.blocking)
	}
	return count(p.total, adjective) + ", " + must + " must be fixed"
}

// commentMarkdown is the whole comment: the text the platform posts on a
// merge request and the job gets as "markdown".
func commentMarkdown(run *cirun.Run, v *Verdict, runURL string, others commitFailures) string {
	heading := sortProblems(v).heading(v)
	if conclusion(v) != conclusionFailure && others.Failed > 0 {
		heading = "Failed on another pipeline"
	}
	return fmt.Sprintf("### %s: %s\n\nCommit `%s`, compared with `%s`.\n\n%s%s", brand.Name(), heading,
		code(shortSHA(run.CommitSHA), 12), code(baselineName(v), 100), others.markdown(), summaryMarkdown(v, runURL))
}

func buildComment(run *cirun.Run, v *Verdict, runURL, marker string, others commitFailures) string {
	return marker + "\n" + commentMarkdown(run, v, runURL, others)
}

func baselineName(v *Verdict) string { return nonEmpty(v.Baseline.Branch, "the default branch") }

// summaryMarkdown is the check's summary: the comment without its heading.
func summaryMarkdown(v *Verdict, runURL string) string {
	p := sortProblems(v)
	var b strings.Builder
	if v.Policy.Mode == cirun.ModeWarn && v.Verdict == cirun.VerdictPass && p.blocking > 0 {
		fmt.Fprintf(&b, "The organization only warns for now, so %s passes.\n\n", CheckName)
	}
	writeGroup(&b, "Must be fixed", p.must)
	writeGroup(&b, "Also new", p.also)
	writeGroup(&b, "Older, not failing the check", p.older)
	for _, r := range p.runReasons {
		fmt.Fprintf(&b, "**%s**: %s\n\n", md(reasonLabel(r.Code), 60), md(runMessage(r.Message), 300))
	}
	if p.hidden > 0 {
		fmt.Fprintf(&b, "- %s. [See them all](%s)\n\n", cirun.NotShownText(p.hidden, p.hiddenBlocking), v.Links.Findings)
	}
	if n := v.withheldText(); n != "" {
		fmt.Fprintf(&b, "%s are not listed here, because %s. [See them in %s](%s)\n\n", n, v.withheldWhy, brand.Name(), runURL)
	}
	if old := v.Summary.PreExisting; old > 0 && !v.public && v.Policy.NewFindingsOnly && v.Baseline.Known {
		verb := "are"
		if old == 1 {
			verb = "is"
		}
		fmt.Fprintf(&b, "%s on `%s` %s not part of this change.\n\n", count(old, "older "), code(baselineName(v), 100), verb)
	}
	if len(p.must)+len(p.also)+len(p.older) > 0 {
		b.WriteString("Wrong or needs more time? Open the problem and say so there.\n")
	}
	fmt.Fprintf(&b, "[See the full run](%s)\n", runURL)
	return b.String()
}

// writeGroup lists the lines of one group; an empty group has no heading. A
// line is what and where, then what to do: a list, not a table, so that text
// from a tool can never break the layout.
func writeGroup(b *strings.Builder, title string, lines []cirun.GateReason) {
	if len(lines) == 0 {
		return
	}
	b.WriteString("#### " + title + "\n\n")
	for _, r := range lines {
		b.WriteString("- **" + md(problemTitle(r), 220) + "**")
		if r.File != "" {
			b.WriteString(" `" + code(location(r), 200) + "`")
		}
		var second []string
		if a := attackNote(r.Code); a != "" {
			second = append(second, a)
		}
		if f := fixSentence(r, md, func(s string) string { return "`" + code(s, 100) + "`" }); f != "" {
			second = append(second, f)
		}
		if r.URL != "" {
			second = append(second, "[Open in "+brand.Name()+"]("+r.URL+")")
		}
		if len(second) > 0 {
			b.WriteString("\\\n  " + strings.Join(second, " "))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

func location(r cirun.GateReason) string {
	if r.Line > 0 {
		return r.File + ":" + strconv.Itoa(r.Line)
	}
	return r.File
}

// problemTitle is "High: what it is".
func problemTitle(r cirun.GateReason) string {
	title := r.Title
	switch {
	case r.IsSecretLine():
		title = "Secret in the code"
		if kind := secretKind(r.SecretType); kind != "" {
			title += ": " + kind
		}
	case r.Package != "" && r.Count > 1:
		title = fmt.Sprintf("%s, %d known vulnerabilities", strings.TrimSpace(r.Package+" "+r.PackageVersion), r.Count)
	case title == "":
		title = r.Message
	}
	if s := strings.ToLower(r.Severity); s != "" {
		title = strings.ToUpper(s[:1]) + s[1:] + ": " + title
	}
	return title
}

var secretKinds = map[string]string{
	"aws_access_key": "AWS access key", "aws_secret_key": "AWS secret key", "private_key": "private key",
	"jwt": "JSON web token", "github_token": "GitHub token", "gitlab_token": "GitLab token", "slack_token": "Slack token",
	"generic_secret": "",
}

// plainSecretKind is a kind name a tool may give: lower-case words, so that
// no key or token passes for a kind.
var plainSecretKind = regexp.MustCompile(`^[a-z][a-z_ -]{0,39}$`)

func secretKind(t string) string {
	if name, ok := secretKinds[t]; ok {
		return name
	}
	if !plainSecretKind.MatchString(t) {
		return ""
	}
	return strings.ReplaceAll(t, "_", " ")
}

func attackNote(c string) string {
	switch c {
	case cirun.ReasonKEV:
		return "Used in real attacks."
	case cirun.ReasonEPSS:
		return "Likely to be attacked."
	}
	return ""
}

// fixSentence says what to do, or "" when nothing is known. text makes a
// tool's words safe, name writes a package name.
func fixSentence(r cirun.GateReason, text func(string, int) string, name func(string) string) string {
	switch {
	case r.IsSecretLine():
		return secretFix
	case r.Package != "":
		if r.FixedVersion == "" {
			return ""
		}
		s := "Fix: move " + text(r.Package, 100) + " to " + text(r.FixedVersion, 100)
		if r.FixedCount > 0 {
			s += fmt.Sprintf(", which fixes %d of %d", r.FixedCount, r.Findings())
		}
		s += "."
		if r.Through != "" {
			s += " It comes in through " + name(r.Through) + "."
		}
		return s
	case r.Fix != "":
		return "Fix: " + text(r.Fix, cirun.MaxFixRunes)
	}
	return ""
}

// annotation is the text of a line in the files view. It is plain text, so
// the address is written out.
func annotation(r cirun.GateReason) (title, message string) {
	title = plain(problemTitle(r), 200)
	var lines []string
	if a := attackNote(r.Code); a != "" {
		lines = append(lines, a)
	}
	if f := fixSentence(r, plain, func(s string) string { return plain(s, 100) }); f != "" {
		lines = append(lines, f)
	}
	if r.RuleID != "" && !r.IsSecretLine() {
		lines = append(lines, "Rule: "+plain(r.RuleID, 200))
	}
	if r.URL != "" {
		lines = append(lines, "Open in "+brand.Name()+": "+r.URL)
	}
	if len(lines) == 0 {
		return title, title
	}
	return title, strings.Join(lines, "\n")
}

// runMessage is a reason about the run itself in today's words; results
// stored earlier carry the old ones.
func runMessage(s string) string {
	s = strings.ReplaceAll(s, "cannot be judged", "could not be checked")
	return strings.Replace(s, "break-glass by an administrator until ", "an administrator let it through until ", 1)
}

func reasonLabel(c string) string {
	switch c {
	case cirun.ReasonScanFailure:
		return "A scan failed"
	case cirun.ReasonNoResults:
		return "No scan results"
	case cirun.ReasonTooManyFindings:
		return "Too many results"
	case cirun.ReasonMissingCapability:
		return "Expected scan missing"
	case cirun.ReasonCapabilityNotStated, cirun.ReasonCapabilityNotSeenYet:
		return "Expected scan not seen"
	case cirun.ReasonUploadNotApplied, cirun.ReasonCapabilityFailed:
		return "Scan results did not arrive"
	case cirun.ReasonOverride:
		return "Let through by an exception"
	case cirun.ReasonNoBaseline:
		return "Nothing to compare with yet"
	case cirun.ReasonClosingOff:
		return "Older problems stay open after this run"
	case cirun.ReasonBaselineEstablished:
		return "First scan recorded"
	}
	return c
}
