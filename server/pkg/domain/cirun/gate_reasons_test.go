package cirun

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func codeFinding(n int, sev string) RunFinding {
	return RunFinding{ID: shared.NewID(), Fingerprint: fmt.Sprintf("code-%d-%s", n, sev), Title: fmt.Sprintf("Injection %d", n),
		RuleID: "sqli", Severity: sev, Source: "sast", Status: "new", FilePath: "app.py", StartLine: n}
}

func libFinding(pkg, version string, n int, sev string, fixed ...string) RunFinding {
	return RunFinding{ID: shared.NewID(), Fingerprint: fmt.Sprintf("%s-%s-%d", pkg, version, n), Title: fmt.Sprintf("%s problem %d", pkg, n),
		RuleID: fmt.Sprintf("CVE-2020-%04d", n), Severity: sev, Source: "sca", Status: "new", FilePath: "requirements.txt",
		Package: pkg, PackageVersion: version, PackageType: "pypi", FixedVersions: fixed}
}

func reasonInput(findings []RunFinding, old map[string]bool) GateInput {
	isNew := map[string]bool{}
	for _, f := range findings {
		if !old[f.Fingerprint] {
			isNew[f.Fingerprint] = true
		}
	}
	p := DefaultGatePolicy()
	return GateInput{Policy: p, PolicySource: ScopeDefault, Findings: findings, NewFingerprints: isNew,
		BaselineBranch: "main", BaselineKnown: true, Now: time.Now(),
		FindingURL: func(id shared.ID) string { return "https://console.example.com/findings/" + id.String() }}
}

// The order the findings of a real merge request arrived in: older library
// findings, the token, the library's, and the injection last.
func TestReasonLinesOneLibraryDoesNotHideCode(t *testing.T) {
	var fs []RunFinding
	old := map[string]bool{}
	for i := range 56 {
		f := libFinding("jinja2", "2.10", i, "high", "3.1.6")
		old[f.Fingerprint] = true
		fs = append(fs, f)
	}
	secret := RunFinding{ID: shared.NewID(), Fingerprint: "s", Title: "Access token", RuleID: "gitlab-pat", Severity: "critical",
		Source: "secret", FindingType: "secret", Status: "new", FilePath: "notify.py", StartLine: 3}
	fs = append(fs, secret)
	for i := range 72 {
		sev := "high"
		if i < 8 {
			sev = "critical"
		}
		fs = append(fs, libFinding("pillow", "8.0.0", 100+i, sev, "8.3.2", "12.3.0"))
	}
	inj := codeFinding(65, "high")
	fs = append(fs, inj)

	v := Evaluate(reasonInput(fs, old))
	if v.Summary.Evaluated != 130 || v.Summary.New != 74 || v.Summary.PreExisting != 56 || v.Summary.Blocking != 74 {
		t.Fatalf("counts must count findings: %+v", v.Summary)
	}
	if len(v.Reasons) != 3 {
		t.Fatalf("want 3 lines, got %d: %+v", len(v.Reasons), v.Reasons)
	}
	if v.Reasons[0].Code != ReasonSecret || v.Reasons[1].FindingID != inj.ID.String() {
		t.Fatalf("want the secret, then the injection: %+v", v.Reasons[:2])
	}
	lib := v.Reasons[2]
	if lib.Count != 72 || lib.Severity != "critical" || lib.Package != "pillow" || lib.PackageVersion != "8.0.0" {
		t.Fatalf("library line: %+v", lib)
	}
	for _, want := range []string{"pillow 8.0.0", "72 blocking vulnerabilities", "worst critical"} {
		if !strings.Contains(lib.Title, want) {
			t.Errorf("title %q lacks %q", lib.Title, want)
		}
	}
	if v.Summary.NotShown != 0 {
		t.Errorf("nothing is left out: %+v", v.Summary)
	}
}

func TestReasonLinesOrder(t *testing.T) {
	kev := libFinding("log4j-core", "2.14.1", 1, "high", "2.17.1")
	kev.IsInKEV = true
	iac := RunFinding{ID: shared.NewID(), Fingerprint: "iac", Title: "Open bucket", Severity: "critical", Source: "iac", Status: "new", FilePath: "main.tf", StartLine: 2}
	oldCode := codeFinding(9, "critical")
	secret := RunFinding{ID: shared.NewID(), Fingerprint: "s", Title: "Token", RuleID: "gitlab-pat", Severity: "high", Source: "secret", FindingType: "secret", Status: "new"}
	in := reasonInput([]RunFinding{oldCode, libFinding("a", "1", 2, "critical"), iac, codeFinding(1, "high"), codeFinding(2, "critical"), kev, secret},
		map[string]bool{oldCode.Fingerprint: true})
	in.Policy.NewFindingsOnly = false
	v := Evaluate(in)
	var got []string
	for _, r := range v.Reasons {
		got = append(got, fmt.Sprintf("%s/%s/%v", r.File, r.Severity, r.PreExisting))
	}
	want := []string{"/high/false", "requirements.txt/high/false", "app.py/critical/false", "app.py/high/false",
		"main.tf/critical/false", "requirements.txt/critical/false", "app.py/critical/true"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("order\n got %v\nwant %v", got, want)
	}
	if v.Reasons[1].Code != ReasonKEV || !strings.Contains(v.Reasons[1].Message, "known-exploited") {
		t.Errorf("a known exploited library must say so: %+v", v.Reasons[1])
	}
}

func TestReasonLinesLibraryFix(t *testing.T) {
	cases := []struct {
		name string
		fs   []RunFinding
		want string
	}{
		{"one version fixes all", []RunFinding{libFinding("p", "1.0.0", 1, "high", "1.2.0"), libFinding("p", "1.0.0", 2, "high", "1.4.0")}, "move to 1.4.0"},
		{"a newer line is needed", []RunFinding{libFinding("p", "1.0.0", 1, "high", "1.2.0"), libFinding("p", "1.0.0", 2, "high", "3.0.0")}, "move to 3.0.0"},
		{"the higher line is fixed later", []RunFinding{libFinding("p", "1.0.0", 1, "high", "2.0.1", "3.0.2"), libFinding("p", "1.0.0", 2, "high", "3.0.0")}, "move to 3.0.2"},
		{"between two maintained lines", []RunFinding{libFinding("p", "26.4.1", 1, "high", "26.4.13", "26.6.3"), libFinding("p", "26.4.1", 2, "high", "26.5.4")}, "move to 26.6.3"},
		{"only some have a fix", []RunFinding{libFinding("p", "1.0.0", 1, "high", "1.2.0"), libFinding("p", "1.0.0", 2, "high")}, "move to 1.2.0 (fixes 1 of 2)"},
		{"none", []RunFinding{libFinding("p", "1.0.0", 1, "high"), libFinding("p", "1.0.0", 2, "high")}, "the version that fixes it is not known"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := Evaluate(reasonInput(c.fs, nil))
			if len(v.Reasons) != 1 || v.Reasons[0].Message != c.want {
				t.Fatalf("got %+v, want %q", v.Reasons, c.want)
			}
		})
	}
	// Two installed versions need two moves; a finding whose library is not
	// known keeps its own line.
	unknown := libFinding("", "", 3, "high")
	v := Evaluate(reasonInput([]RunFinding{libFinding("p", "1.0.0", 1, "high"), libFinding("p", "2.0.0", 2, "high"), unknown}, nil))
	if len(v.Reasons) != 3 {
		t.Fatalf("want 3 lines, got %+v", v.Reasons)
	}
}

func TestReasonLinesCapSaysWhatIsMissing(t *testing.T) {
	var fs []RunFinding
	for i := range 30 {
		f := codeFinding(1000+i, "critical")
		f.RuleID = "style"
		fs = append(fs, f)
	}
	for i := range 60 {
		fs = append(fs, codeFinding(i+1, "high"))
	}
	in := reasonInput(fs, nil)
	in.Policy.Modes = PolicyModes{Rules: map[string]string{"style": FindingModeComment}}
	in.ScanFailures = 1
	v := Evaluate(in)
	shown, notShown := 0, 0
	for _, r := range v.Reasons {
		switch r.Code {
		case ReasonSeverity:
			if r.Mode != "" {
				t.Fatalf("a line that does not block took a place: %+v", r)
			}
			shown++
		case ReasonNotShown:
			notShown++
			if r.Message != "40 more problems are not shown here, 10 of them blocking" {
				t.Errorf("message %q", r.Message)
			}
		}
	}
	if v.Reasons[0].Code != ReasonScanFailure || shown != MaxReasons || notShown != 1 {
		t.Fatalf("first %q, shown %d, not shown lines %d", v.Reasons[0].Code, shown, notShown)
	}
	if v.Summary.Blocking != 61 || v.Summary.NotShown != 40 || v.Summary.NotShownBlocking != 10 {
		t.Fatalf("summary %+v", v.Summary)
	}
}

func TestDecidedReadsEveryBlockingFinding(t *testing.T) {
	var fs []RunFinding
	for i := range 60 {
		fs = append(fs, codeFinding(i+1, "high"))
	}
	late := codeFinding(99, "critical")
	late.Severity = "critical"
	fs = append(fs, late)
	for i := range 3 {
		fs = append(fs, libFinding("p", "1", i, "high"))
	}
	in := reasonInput(fs, nil)
	v := Evaluate(in)
	raw, err := json.Marshal(NewJudgeSnapshot(in, "").WithBlocked(v))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := ParseJudgeSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(time.Hour)
	live := make([]RunFinding, len(fs))
	for i, f := range fs {
		f.Status, f.AcceptanceExpiresAt = DecisionAccepted, &end
		live[i] = f
	}
	_, judged, err := Rejudge(snap, live, nil, time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	counts, ids := DecidedByDecision(snap.Blocked(v), judged, time.Now())
	if counts[DecisionAccepted] != 64 || len(ids) != 64 {
		t.Fatalf("want every blocking finding, got %v (%d)", counts, len(ids))
	}
	if !SeriousReopen(snap.Blocked(v), []shared.ID{late.ID}) {
		t.Error("a critical finding is serious, listed or not")
	}

	// A snapshot from before: the stored reasons say what blocked.
	for i := range snap.Findings {
		snap.Findings[i].Blocked = ""
	}
	if counts, _ := DecidedByDecision(snap.Blocked(v), judged, time.Now()); counts[DecisionAccepted] == 0 {
		t.Error("an old run is still judged from its reasons")
	}
}

// The one line of a library says how many of its findings an exception
// matches without enough approvals, and a reader outside gets the line
// without a word about it.
func TestReasonLinesExceptionShortOfApproval(t *testing.T) {
	const missing = ", but a second approval of that exception is missing"
	for _, tc := range []struct {
		findings, short int
		want            string
	}{{3, 0, "move to 2.0.0"}, {3, 2, "move to 2.0.0; an exception matches 2 of 3" + missing}, {1, 1, "move to 2.0.0; an exception matches it" + missing}} {
		var fs []RunFinding
		for i := range tc.findings {
			f := libFinding("pillow", "1.0.0", i, "high", "2.0.0")
			f.ExceptionShort = i >= tc.findings-tc.short // the worst one is the first
			fs = append(fs, f)
		}
		v := Evaluate(reasonInput(fs, nil))
		if len(v.Reasons) != 1 {
			t.Fatalf("%+v: %d lines", tc, len(v.Reasons))
		}
		r := v.Reasons[0]
		if r.Message != tc.want || r.ExceptionShort != (tc.short > 0) {
			t.Errorf("%d of %d: %q, short %v", tc.short, tc.findings, r.Message, r.ExceptionShort)
		}
		if out := r.WithoutException(); out.Message != "move to 2.0.0" || out.ExceptionShort {
			t.Errorf("for a reader outside: %+v", out)
		}
	}
}
