package cirun

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The lines of a verdict (docs/specs/ci-gate-reason-lines.md): one per
// finding, but one per library, so that a library with many vulnerabilities
// never hides the code a change adds.

// findingLine is one finding the policy lists, before grouping.
type findingLine struct {
	r GateReason
	f RunFinding
}

// Groups of lines, in the order they are listed.
const (
	groupSecret = iota
	groupExploited
	groupCode
	groupInfrastructure
	groupLibrary
)

func lineGroup(l findingLine) int {
	switch {
	case l.r.Code == ReasonSecret || l.r.Code == ReasonSecretPreExisting:
		return groupSecret
	case l.r.Code == ReasonKEV:
		return groupExploited
	case l.f.IsVulnerability():
		return groupLibrary
	case strings.EqualFold(l.f.Source, "iac"):
		return groupInfrastructure
	}
	return groupCode
}

// libraryKey groups the findings of one library at one installed version. ""
// for a finding that keeps its own line: not a library's, or the library is
// not known. Old and new findings, and lines of another mode, never mix.
func (l findingLine) libraryKey() string {
	if !l.f.IsVulnerability() || l.f.Package == "" {
		return ""
	}
	return strings.Join([]string{fmt.Sprint(l.r.PreExisting), l.r.Mode, l.f.PackageType, l.f.Package, l.f.PackageVersion}, "\x00")
}

// orderedLine is a line ready to list: its reason and what orders it.
type orderedLine struct {
	r     GateReason
	group int
}

// compareLines orders new before old, blocking before not, then the group,
// then the highest severity, then the place in the code.
func compareLines(a, b orderedLine) int {
	after := func(x bool) int {
		if x {
			return 1
		}
		return 0
	}
	return cmp.Or(
		cmp.Compare(after(a.r.PreExisting), after(b.r.PreExisting)),
		cmp.Compare(after(!a.r.Blocks()), after(!b.r.Blocks())),
		cmp.Compare(a.group, b.group),
		cmp.Compare(severityRank[strings.ToLower(b.r.Severity)], severityRank[strings.ToLower(a.r.Severity)]),
		cmp.Compare(a.r.File, b.r.File),
		cmp.Compare(a.r.Line, b.r.Line),
	)
}

// informs reports whether the reason only informs, whatever its mode.
func informs(code string) bool {
	switch code {
	case ReasonSecretPreExisting, ReasonNoBaseline, ReasonClosingOff, ReasonBaselineEstablished, ReasonOverride, ReasonNotShown,
		ReasonCapabilityNotStated, ReasonCapabilityNotSeenYet:
		return true
	}
	return false
}

// Blocks reports whether the reason fails the gate.
func (r GateReason) Blocks() bool { return r.Mode == "" && !informs(r.Code) }

// Findings is how many findings the reason stands for.
func (r GateReason) Findings() int { return max(r.Count, 1) }

// leftOut counts the findings no line shows: all of them, the blocking ones,
// and the same for those that were there before the change.
type leftOut struct{ all, blocking, old, oldBlocking int }

func (c *leftOut) add(r GateReason) {
	n, b := r.Findings(), 0
	if r.Blocks() {
		b = n
	}
	c.all, c.blocking = c.all+n, c.blocking+b
	if r.PreExisting {
		c.old, c.oldBlocking = c.old+n, c.oldBlocking+b
	}
}

// listFindings groups and orders the lines and keeps at most limit of them.
// Blocking lines take the places first. It returns the lines, and the findings
// no line shows.
func listFindings(lines []findingLine, limit int) (out []GateReason, left leftOut) {
	libraries := map[string][]findingLine{}
	ordered := make([]orderedLine, 0, len(lines))
	keys := []string{}
	for _, l := range lines {
		key := l.libraryKey()
		if key == "" {
			r := l.r
			if l.f.ExceptionShort && r.Code != ReasonSecretPreExisting {
				r = r.withShortException(1)
			}
			ordered = append(ordered, orderedLine{r: r, group: lineGroup(l)})
			continue
		}
		if _, ok := libraries[key]; !ok {
			keys = append(keys, key)
		}
		libraries[key] = append(libraries[key], l)
	}
	for _, key := range keys {
		ordered = append(ordered, libraryLine(libraries[key]))
	}
	slices.SortStableFunc(ordered, compareLines)

	blocking := 0
	for _, l := range ordered {
		if l.r.Blocks() {
			blocking++
		}
	}
	places := map[bool]int{true: limit, false: max(limit-blocking, 0)}
	for _, l := range ordered {
		b := l.r.Blocks()
		if places[b] > 0 {
			places[b]--
			out = append(out, l.r)
			continue
		}
		left.add(l.r)
	}
	return out, left
}

// libraryLine is the one line of a library's findings. It opens the worst of
// them, whose page lists what an update of the library fixes.
func libraryLine(ls []findingLine) orderedLine {
	worst, exploited, short := ls[0], 0, 0
	siblings := make([]vulnerability.PackageFixSibling, 0, len(ls))
	files := map[string]bool{}
	for _, l := range ls {
		if compareLines(orderedLine{l.r, lineGroup(l)}, orderedLine{worst.r, lineGroup(worst)}) < 0 {
			worst = l
		}
		if l.r.Code == ReasonKEV {
			exploited++
		}
		if l.f.ExceptionShort {
			short++
		}
		files[l.r.File] = true
		siblings = append(siblings, vulnerability.PackageFixSibling{ID: l.r.FindingID, Fixed: l.f.FixedVersions})
	}
	r := worst.r
	for _, l := range ls { // a known exploited one is not always the most severe
		if severityRank[strings.ToLower(l.r.Severity)] > severityRank[strings.ToLower(r.Severity)] {
			r.Severity = l.r.Severity
		}
	}
	r.Package, r.PackageVersion = worst.f.Package, worst.f.PackageVersion
	name := strings.TrimSpace(r.Package + " " + r.PackageVersion)
	fix, fixes := libraryFix(worst.f.PackageType, worst.f.PackageVersion, siblings)
	r.FixedVersion = fix
	if len(ls) == 1 {
		r.Title = name + ": " + r.Title
	} else {
		r.Count = len(ls)
		// The library can have more: only those this line stands for are counted.
		kind := "vulnerabilities"
		if r.Blocks() {
			kind = "blocking vulnerabilities"
		}
		r.Title = fmt.Sprintf("%s: %d %s, worst %s", name, len(ls), kind, strings.ToLower(r.Severity))
	}
	switch {
	case fix == "":
		r.Message = "the version that fixes it is not known"
	case fixes < len(ls):
		r.FixedCount = fixes
		r.Message = fmt.Sprintf("move to %s (fixes %d of %d)", fix, fixes, len(ls))
	default:
		r.Message = "move to " + fix
	}
	if exploited > 0 {
		r.Message += fmt.Sprintf("; %d on the known-exploited list", exploited)
	}
	if len(files) > 1 {
		r.Message += fmt.Sprintf("; in %d files", len(files))
	}
	return orderedLine{r: r.withShortException(short), group: lineGroup(worst)}
}

// libraryFix is the version to move to, and how many of the findings it
// fixes: the one that fixes every finding with a known fix when there is one,
// because anything lower leaves the gate failing.
func libraryFix(packageType, installed string, siblings []vulnerability.PackageFixSibling) (version string, fixes int) {
	plan := vulnerability.PlanPackageFix(packageType, installed, siblings)
	if plan.Complete != "" {
		return plan.Complete, plan.CompleteResolves
	}
	if plan.Target != "" {
		return plan.Target, len(plan.Resolved)
	}
	// Fixed versions that cannot be compared with the installed one.
	seen := []string{}
	for _, s := range siblings {
		if len(s.Fixed) > 0 {
			fixes++
		}
		for _, v := range s.Fixed {
			if !slices.Contains(seen, v) {
				seen = append(seen, v)
			}
		}
	}
	return strings.Join(seen[:min(len(seen), 3)], " or "), fixes
}

// NotShownReason says how many findings no line shows. It is a reason of its
// own, so the CI runners in use print it like any other.
func NotShownReason(n, blocking int) GateReason {
	return GateReason{Code: ReasonNotShown, Message: NotShownText(n, blocking)}
}

// NotShownText says how many problems are not listed, and how many of them
// block.
func NotShownText(n, blocking int) string {
	msg := fmt.Sprintf("%d more problems are not shown here", n)
	if n == 1 {
		msg = "1 more problem is not shown here"
	}
	if blocking > 0 {
		msg += fmt.Sprintf(", %d of them blocking", blocking)
	}
	return msg
}
