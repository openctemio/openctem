package automation

import (
	"context"
	"fmt"
	"maps"
	"math/rand"
	"slices"
	"strings"
	"sync"
	"testing"

	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Which steps of an automation run for one subject. The graphs are written
// as lines: "a>b" goes from step a to step b, "c:yes>b" is the Yes line of
// the condition c. The first letter of a step is its kind: t trigger,
// c condition, n notification, anything else an action.

func reachGraph(t *testing.T, lines ...string) *automationdom.Workflow {
	t.Helper()
	wf, err := automationdom.NewWorkflow(shared.NewID(), "graph", "")
	if err != nil {
		t.Fatal(err)
	}
	owner := shared.NewID()
	wf.CreatedBy = &owner
	add := func(key string) {
		if wf.GetNodeByKey(key) != nil {
			return
		}
		kind := map[byte]automationdom.NodeType{'t': automationdom.NodeTypeTrigger, 'c': automationdom.NodeTypeCondition,
			'n': automationdom.NodeTypeNotification}[key[0]]
		if kind == "" {
			kind = automationdom.NodeTypeAction
		}
		n, err := automationdom.NewNode(wf.ID, key, kind, key)
		if err != nil {
			t.Fatal(err)
		}
		switch kind {
		case automationdom.NodeTypeTrigger:
			err = n.SetTriggerConfig(automationdom.TriggerTypeManual, nil)
		case automationdom.NodeTypeCondition:
			err = n.SetConditionConfig("trigger." + key + " == yes")
		case automationdom.NodeTypeNotification:
			err = n.SetNotificationConfig(automationdom.NotificationTypeEmail, nil)
		default:
			err = n.SetActionConfig(automationdom.ActionTypeAddTags, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		wf.AddNode(n)
	}
	for _, l := range lines {
		from, to, _ := strings.Cut(l, ">")
		from, handle, _ := strings.Cut(from, ":")
		add(from)
		add(to)
		e, err := automationdom.NewEdge(wf.ID, from, to)
		if err != nil {
			t.Fatal(err)
		}
		if handle != "" {
			e.SetSourceHandle(handle)
		}
		wf.AddEdge(e)
	}
	if err := wf.ValidateGraph(); err != nil {
		t.Fatalf("graph %v: %v", lines, err)
	}
	return wf
}

// reachStore keeps a run and its steps the way the database does: what the
// executor reads back is what it wrote, never the objects it holds.
type reachStore struct {
	wf    *automationdom.Workflow
	run   automationdom.Run
	steps []automationdom.NodeRun
}

type (
	reachRuns struct {
		automationdom.RunRepository
		s *reachStore
	}
	reachSteps struct {
		automationdom.NodeRunRepository
		s *reachStore
	}
	reachWorkflows struct {
		automationdom.WorkflowRepository
		s *reachStore
	}
)

func (r reachRuns) GetWithNodeRuns(context.Context, shared.ID) (*automationdom.Run, error) {
	run := r.s.run
	run.NodeRuns = nil
	for _, st := range r.s.steps {
		run.NodeRuns = append(run.NodeRuns, &st)
	}
	return &run, nil
}

func (r reachRuns) GetByTenantAndID(context.Context, shared.ID, shared.ID) (*automationdom.Run, error) {
	run := r.s.run
	return &run, nil
}

func (r reachRuns) Update(_ context.Context, run *automationdom.Run) error {
	r.s.run = *run
	return nil
}

func (r reachRuns) LatestOutcomes(context.Context, shared.ID, shared.ID, int) ([]automationdom.RunStatus, error) {
	return nil, nil
}

func (r reachSteps) Update(_ context.Context, nr *automationdom.NodeRun) error {
	for i := range r.s.steps {
		if r.s.steps[i].ID == nr.ID {
			r.s.steps[i] = *nr
		}
	}
	return nil
}

func (r reachWorkflows) GetWithGraph(context.Context, shared.ID) (*automationdom.Workflow, error) {
	return r.s.wf, nil
}

func (r reachWorkflows) GetByTenantAndID(context.Context, shared.ID, shared.ID) (*automationdom.Workflow, error) {
	return r.s.wf, nil
}

func (r reachWorkflows) Update(context.Context, *automationdom.Workflow) error { return nil }

// reachActs records the steps that acted (live) or were evaluated.
type reachActs struct {
	mu   sync.Mutex
	keys []string
	fail map[string]bool
}

func (a *reachActs) did(key string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keys = append(a.keys, key)
	if a.fail[key] {
		return shared.ErrInternal
	}
	return nil
}

func (a *reachActs) Execute(_ context.Context, in *ActionInput) (map[string]any, error) {
	return map[string]any{}, a.did(in.NodeKey)
}

func (a *reachActs) Send(_ context.Context, in *NotificationInput) (map[string]any, error) {
	return map[string]any{}, a.did(in.NodeKey)
}

func (a *reachActs) Evaluate(_ context.Context, in *EvalInput) (*Effect, error) {
	return &Effect{Trace: automationdom.StepTrace{In: 1, Out: 1}, Output: map[string]any{}, Changes: 1}, a.did(in.NodeKey)
}

func (a *reachActs) sorted() string {
	keys := slices.Clone(a.keys)
	slices.Sort(keys)
	return strings.Join(keys, " ")
}

type reachAllow struct{}

func (reachAllow) AuthorizeStep(ctx context.Context, _ StepAuthorization) (context.Context, error) {
	return ctx, nil
}

// reachTrigger answers Yes to the named conditions and No to the others.
func reachTrigger(yes ...string) map[string]any {
	out := map[string]any{}
	for _, c := range yes {
		out[c] = "yes"
	}
	return out
}

type reachRun struct {
	store *reachStore
	acts  *reachActs
	exec  *WorkflowExecutor
}

func newReachRun(t *testing.T, wf *automationdom.Workflow, mode automationdom.Mode, trigger map[string]any) *reachRun {
	t.Helper()
	run, err := automationdom.NewRun(wf.ID, wf.TenantID, automationdom.TriggerTypeManual, trigger)
	if err != nil {
		t.Fatal(err)
	}
	run.Mode = mode
	run.TotalNodes = len(wf.Nodes)
	s := &reachStore{wf: wf, run: *run}
	for _, n := range wf.Nodes {
		nr, err := automationdom.NewNodeRun(run.ID, n.ID, n.NodeKey, n.NodeType)
		if err != nil {
			t.Fatal(err)
		}
		s.steps = append(s.steps, *nr)
	}
	acts := &reachActs{}
	e := NewWorkflowExecutor(reachWorkflows{s: s}, reachRuns{s: s}, reachSteps{s: s}, logger.NewNop(),
		WithExecutorStepAuthorizer(reachAllow{}), WithExecutorNotificationHandler(acts), WithExecutorEvaluator(acts))
	e.RegisterActionHandler(automationdom.ActionTypeAddTags, acts)
	return &reachRun{store: s, acts: acts, exec: e}
}

func (r *reachRun) execute(t *testing.T) *reachRun {
	t.Helper()
	if err := r.exec.ExecuteWithTenant(context.Background(), r.store.run.ID, r.store.run.TenantID); err != nil {
		t.Fatal(err)
	}
	return r
}

// status is the stored status of a step.
func (r *reachRun) status(key string) automationdom.NodeRunStatus {
	for _, st := range r.store.steps {
		if st.NodeKey == key {
			return st.Status
		}
	}
	return ""
}

// resume does what the approval of a paused run stores.
func (r *reachRun) resume(t *testing.T) *reachRun {
	t.Helper()
	if r.store.run.Status != automationdom.RunStatusPaused {
		t.Fatalf("run is %s, want paused", r.store.run.Status)
	}
	r.store.run.Status = automationdom.RunStatusPending
	r.store.run.Context = map[string]any{"change_cap_confirmed": true}
	return r.execute(t)
}

// previewActs are the steps the preview shows as acting for the subject.
func previewActs(t *testing.T, wf *automationdom.Workflow, trigger map[string]any) string {
	t.Helper()
	acts, _ := previewTrace(t, wf, trigger)
	return acts.sorted()
}

// previewTrace is what the preview would do and what it says of each step.
func previewTrace(t *testing.T, wf *automationdom.Workflow, trigger map[string]any) (*reachActs, map[string]automationdom.StepAggregate) {
	t.Helper()
	acts := &reachActs{}
	sum := newTraceSum(wf)
	s := &WorkflowService{evaluator: acts}
	err := s.previewOne(context.Background(), wf, previewSubject{id: "x", trigger: trigger},
		sum, &PreviewResult{})
	if err != nil {
		t.Fatal(err)
	}
	steps := map[string]automationdom.StepAggregate{}
	for _, st := range sum.list() {
		steps[st.NodeKey] = st
	}
	return acts, steps
}

// A step runs only when the way to it was taken, however far behind the
// condition it stands; preview, simulate and a live run say the same.
func TestStepsReached(t *testing.T) {
	twoSteps := []string{"t>c1", "c1:yes>issue", "issue>n1"}
	twoConditions := []string{"t>c1", "c1:yes>c2", "c2:yes>request"}
	noLine := []string{"t>c1", "c1:no>issue", "issue>n1"}
	bothLines := []string{"t>c1", "c1:yes>a", "a>a2", "c1:no>b", "b>b2"}
	twoWays := []string{"t>c1", "c1:yes>a", "c1:no>b", "a>end", "b>end"}
	besides := []string{"t>c1", "c1:yes>a", "a>end", "t>b", "b>end"}
	three := []string{"t>c1", "c1:yes>c2", "c2:yes>c3", "c3:yes>a", "c3:no>b"}
	behindNo := []string{"t>c1", "c1:yes>c2", "c2:no>a", "a>n1"}
	conditions := []string{"t>c1", "t>c2", "c1:yes>a", "c2:yes>a", "a>n1"}
	// c1 "Critical?" and c2 "Public?" meet at one step. When c1 says No, c2
	// is not asked, so its answer cannot hold the step back.
	joined := []string{"t>c1", "c1:yes>mark", "mark>c2", "c2:no>notify", "c1:no>assign", "assign>notify"}
	joinedDirectly := []string{"t>c1", "c1:yes>mark", "mark>c2", "c2:no>send", "c1:no>send"}
	bothToOne := []string{"t>c1", "c1:yes>a", "c1:no>a", "a>b", "t>z"}
	cases := []struct {
		name  string
		graph []string
		yes   []string
		want  string
	}{
		{"yes line taken", twoSteps, []string{"c1"}, "issue n1"},
		{"step behind a skipped step", twoSteps, nil, ""},
		{"no line taken", noLine, nil, "issue n1"},
		{"step behind a skipped step of the no line", noLine, []string{"c1"}, ""},
		{"both lines, yes", bothLines, []string{"c1"}, "a a2"},
		{"both lines, no", bothLines, nil, "b b2"},
		{"two conditions in a row, both hold", twoConditions, []string{"c1", "c2"}, "request"},
		{"two conditions in a row, the first does not hold", twoConditions, []string{"c2"}, ""},
		{"two conditions in a row, the second does not hold", twoConditions, []string{"c1"}, ""},
		{"two conditions in a row, none holds", twoConditions, nil, ""},
		{"no line of a skipped condition", behindNo, nil, ""},
		{"no line of a skipped condition that would hold", behindNo, []string{"c2"}, ""},
		{"no line of the second condition", behindNo, []string{"c1"}, "a n1"},
		{"three conditions, the first does not hold", three, []string{"c2", "c3"}, ""},
		{"three conditions, the second does not hold", three, []string{"c1", "c3"}, ""},
		{"three conditions, all hold", three, []string{"c1", "c2", "c3"}, "a"},
		{"two ways, one taken", twoWays, []string{"c1"}, "a end"},
		{"two ways, the other taken", twoWays, nil, "b end"},
		{"a way besides the condition", besides, nil, "b end"},
		{"both lines of one condition on one step, yes", bothToOne, []string{"c1"}, "z"},
		{"both lines of one condition on one step, no", bothToOne, nil, "z"},
		{"joined after a step, critical and public", joined, []string{"c1", "c2"}, "mark"},
		{"joined after a step, critical", joined, []string{"c1"}, "mark notify"},
		{"joined after a step, public", joined, []string{"c2"}, "assign notify"},
		{"joined after a step, neither", joined, nil, "assign notify"},
		{"joined directly, critical and public", joinedDirectly, []string{"c1", "c2"}, "mark"},
		{"joined directly, critical", joinedDirectly, []string{"c1"}, "mark"},
		{"joined directly, public", joinedDirectly, []string{"c2"}, "send"},
		{"joined directly, neither", joinedDirectly, nil, "send"},
		{"two conditions on one step, both hold", conditions, []string{"c1", "c2"}, "a n1"},
		{"two conditions on one step, one holds", conditions, []string{"c1"}, ""},
		{"two conditions on one step, none holds", conditions, nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []automationdom.Mode{automationdom.ModeLive, automationdom.ModeSimulate} {
				r := newReachRun(t, reachGraph(t, tc.graph...), mode, reachTrigger(tc.yes...)).execute(t)
				if got := r.acts.sorted(); got != tc.want {
					t.Errorf("%s run: steps [%s], want [%s]", mode, got, tc.want)
				}
				for _, st := range r.store.steps {
					if !st.Status.IsTerminal() {
						t.Errorf("%s run: step %s ended %s", mode, st.NodeKey, st.Status)
					}
				}
			}
			if got := previewActs(t, reachGraph(t, tc.graph...), reachTrigger(tc.yes...)); got != tc.want {
				t.Errorf("preview: steps [%s], want [%s]", got, tc.want)
			}
		})
	}
}

// A run that waited at its change cap goes on with what is stored: a step
// that was skipped before the pause does not lead anywhere after it.
func TestStepsReached_AfterAPause(t *testing.T) {
	cases := []struct {
		name    string
		graph   []string
		skipped string // stored as skipped before the pause
		want    string
	}{
		{"step behind a skipped step", []string{"t>a", "a>c1", "c1:yes>issue", "a>c3", "c3:no>b", "issue>x", "issue>end", "b>end"}, "issue", "a b end"},
		{"condition behind a skipped condition", []string{"t>a", "a>c1", "c1:yes>c2", "a>c3", "c3:no>b", "c2:yes>x", "c2:no>y"}, "c2", "a b"},
		{"joined after a step", []string{"t>a", "a>c1", "c1:yes>mark", "mark>c2", "c2:no>notify", "c1:no>assign", "assign>notify"}, "mark", "a assign notify"},
		{"joined directly", []string{"t>a", "a>c1", "c1:yes>mark", "mark>c2", "c2:no>send", "c1:no>send"}, "c2", "a send"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wf := reachGraph(t, tc.graph...)
			wf.MaxChangesPerRun = 1
			r := newReachRun(t, wf, automationdom.ModeLive, reachTrigger("c2")).execute(t)
			if got := r.acts.sorted(); got != "a" {
				t.Fatalf("before the pause: steps [%s], want [a]", got)
			}
			if got := r.status(tc.skipped); got != automationdom.NodeRunStatusSkipped {
				t.Fatalf("before the pause: %s is %s, want skipped", tc.skipped, got)
			}
			if got := r.resume(t).acts.sorted(); got != tc.want {
				t.Errorf("after the pause: steps [%s], want [%s]", got, tc.want)
			}
			if r.store.run.Status != automationdom.RunStatusCompleted {
				t.Errorf("run ended %s", r.store.run.Status)
			}
		})
	}
}

// The step that says why: skipped with the branch as its reason, never
// recorded as done.
func TestStepsReached_SkippedStepSaysWhy(t *testing.T) {
	r := newReachRun(t, reachGraph(t, "t>c1", "c1:yes>c2", "c2:yes>issue", "issue>n1"), automationdom.ModeLive, reachTrigger("c2")).execute(t)
	for _, st := range r.store.steps {
		if !slices.Contains([]string{"c2", "issue", "n1"}, st.NodeKey) {
			continue
		}
		if st.Status != automationdom.NodeRunStatusSkipped || st.InCount != 0 || !maps.Equal(st.Skipped, map[string]int{automationdom.SkipBranchNotTaken: 1}) {
			t.Errorf("step %s: %s in=%d skipped=%v", st.NodeKey, st.Status, st.InCount, st.Skipped)
		}
	}
}

// A failed step still ends its way, and only its way.
func TestStepsReached_FailedStepEndsItsWay(t *testing.T) {
	r := newReachRun(t, reachGraph(t, "t>a", "a>a2", "t>b", "b>b2"), automationdom.ModeLive, reachTrigger())
	r.acts.fail = map[string]bool{"a": true}
	if got := r.execute(t).acts.sorted(); got != "a b b2" {
		t.Errorf("steps [%s], want [a b b2]", got)
	}
	if got := r.status("a2"); got != automationdom.NodeRunStatusSkipped {
		t.Errorf("a2 is %s", got)
	}
}

// Yes and No of one condition that both lead straight to one step: one of
// them always says no, so the step never runs, and every run and the preview
// say that instead of naming a branch.
func TestStepsReached_BothAnswersToOneStep(t *testing.T) {
	lines := []string{"t>c1", "c1:yes>a", "c1:no>a", "a>b"}
	for _, trigger := range []map[string]any{reachTrigger(), reachTrigger("c1")} {
		want := map[string]map[string]int{"a": {automationdom.SkipBothAnswers: 1}, "b": {automationdom.SkipBranchNotTaken: 1}}
		_, steps := previewTrace(t, reachGraph(t, lines...), trigger)
		r := newReachRun(t, reachGraph(t, lines...), automationdom.ModeLive, trigger).execute(t)
		for key, reason := range want {
			if got := steps[key]; got.In != 0 || !maps.Equal(got.Skipped, reason) {
				t.Errorf("preview: %s in %d skipped %v, want %v", key, got.In, got.Skipped, reason)
			}
			for _, st := range r.store.steps {
				if st.NodeKey == key && !maps.Equal(st.Skipped, reason) {
					t.Errorf("live: %s skipped %v, want %v", key, st.Skipped, reason)
				}
			}
		}
	}
}

// Old graphs may hold a line of a condition without Yes or No, which a save
// refuses today: any answer takes it, but not past a line that names one.
func TestStepsReached_LineWithoutAnAnswer(t *testing.T) {
	cases := []struct {
		handles []string
		exits   map[string]string
		want    bool
	}{
		{[]string{""}, map[string]string{"c1": "yes"}, true},
		{[]string{""}, map[string]string{"c1": "no"}, true},
		{[]string{""}, nil, false},
		{[]string{"", "yes"}, map[string]string{"c1": "yes"}, true},
		{[]string{"", "yes"}, map[string]string{"c1": "no"}, false},
		{[]string{"no", ""}, map[string]string{"c1": "yes"}, false},
	}
	for _, tc := range cases {
		wf := reachGraph(t, "t>c1", "c1:yes>a")
		wf.Edges = wf.Edges[:1]
		for _, h := range tc.handles {
			wf.Edges = append(wf.Edges, &automationdom.Edge{SourceNodeKey: "c1", TargetNodeKey: "a", SourceHandle: h})
		}
		got, _ := stepReached(wf, "a", previewSteps{ran: map[string]bool{"t": true, "c1": true}, exits: tc.exits})
		if got != tc.want {
			t.Errorf("lines %q, answer %v: runs %v, want %v", tc.handles, tc.exits, got, tc.want)
		}
	}
}

// Two sides that meet again: the step after them runs once, after the side
// that was taken has finished, however long that side is.
func TestStepsReached_SidesMeetAgain(t *testing.T) {
	cases := []struct {
		name  string
		graph []string
		yes   []string
		want  string
	}{
		{"yes", []string{"t>c1", "c1:yes>a", "c1:no>b", "a>x", "b>x"}, []string{"c1"}, "a x"},
		{"no", []string{"t>c1", "c1:yes>a", "c1:no>b", "a>x", "b>x"}, nil, "b x"},
		{"the taken side is the longer one", []string{"t>c1", "c1:yes>a", "c1:no>b", "b>x", "a>a2", "a2>a3", "a3>x"}, []string{"c1"}, "a a2 a3 x"},
		{"the skipped side is the longer one", []string{"t>c1", "c1:yes>a", "c1:no>b", "b>x", "a>a2", "a2>a3", "a3>x"}, nil, "b x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newReachRun(t, reachGraph(t, tc.graph...), automationdom.ModeLive, reachTrigger(tc.yes...)).execute(t)
			if got := strings.Join(r.acts.keys, " "); got != tc.want {
				t.Errorf("steps in order [%s], want [%s]", got, tc.want)
			}
		})
	}
}

// A step after a failed step and a completed one does not run.
func TestStepsReached_FailedAndCompletedBefore(t *testing.T) {
	for _, first := range []string{"a", "b"} {
		r := newReachRun(t, reachGraph(t, "t>a", "t>b", "a>x", "b>x", "x>y"), automationdom.ModeLive, nil)
		r.acts.fail = map[string]bool{first: true}
		if got := r.execute(t).acts.sorted(); got != "a b" {
			t.Errorf("%s failed: steps [%s], want [a b]", first, got)
		}
		for _, key := range []string{"x", "y"} {
			if got := r.status(key); got != automationdom.NodeRunStatusSkipped {
				t.Errorf("%s failed: %s is %s, want skipped", first, key, got)
			}
		}
		if r.store.run.Status != automationdom.RunStatusFailed {
			t.Errorf("%s failed: run ended %s", first, r.store.run.Status)
		}
	}
}

// The changes a run made before it waited count towards its cap when it
// goes on without a publisher's word.
func TestStepsReached_ChangesCountOnAfterAPause(t *testing.T) {
	wf := reachGraph(t, "t>a", "a>b", "b>d", "d>e")
	wf.MaxChangesPerRun = 2
	r := newReachRun(t, wf, automationdom.ModeLive, nil).execute(t)
	if got := r.acts.sorted(); got != "a b" || r.store.run.Status != automationdom.RunStatusPaused {
		t.Fatalf("steps [%s], run %s; want [a b], paused", got, r.store.run.Status)
	}
	r.store.run.Status = automationdom.RunStatusPending
	if got := r.execute(t).acts.sorted(); got != "a b" || r.store.run.Status != automationdom.RunStatusPaused {
		t.Errorf("steps [%s], run %s; want still [a b], paused", got, r.store.run.Status)
	}
	if got := r.resume(t).acts.sorted(); got != "a b d e" || r.store.run.Status != automationdom.RunStatusCompleted {
		t.Errorf("steps [%s], run %s; want [a b d e], completed", got, r.store.run.Status)
	}
}

// randomGraph is a graph of up to nine steps behind one or two triggers,
// each led to by one to three lines, and the answers of its conditions.
func randomGraph(rnd *rand.Rand) (lines, yes []string) {
	keys := []string{"t1"}
	if rnd.Intn(4) == 0 {
		keys = append(keys, "t2")
	}
	triggers := len(keys)
	for i := range 2 + rnd.Intn(8) {
		key := fmt.Sprintf("%c%d", "ccan"[rnd.Intn(4)], i)
		if key[0] == 'c' && rnd.Intn(2) == 0 {
			yes = append(yes, key)
		}
		for _, from := range rnd.Perm(len(keys))[:min(1+rnd.Intn(3), len(keys))] {
			l := keys[from]
			if l[0] == 'c' {
				l += [...]string{":yes", ":no"}[rnd.Intn(2)]
			}
			lines = append(lines, l+">"+key)
			if l[0] == 'c' && rnd.Intn(8) == 0 {
				other := map[string]string{"yes": "no", "no": "yes"}
				from, handle, _ := strings.Cut(l, ":")
				lines = append(lines, from+":"+other[handle]+">"+key)
			}
		}
		keys = append(keys, key)
	}
	// A trigger nothing follows is still part of the graph.
	for _, tr := range keys[:triggers] {
		if !slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, tr+">") }) {
			lines = append(lines, tr+">"+keys[triggers])
		}
	}
	return lines, yes
}

// ranBefore is what a live run did before stepReached: a step was kept from
// running only by a line of a condition that ran and gave the other answer,
// whatever became of the other steps before it. heldBy names, for each step
// that did not run, the conditions that kept it. The lines come in the
// order of the steps.
func ranBefore(lines, yes []string) (ran map[string]bool, heldBy map[string][]string) {
	ran, heldBy = map[string]bool{}, map[string][]string{}
	for _, l := range lines {
		from, to, _ := strings.Cut(l, ">")
		key, handle, isCondition := strings.Cut(from, ":")
		if key[0] == 't' {
			ran[key] = true
		}
		if _, seen := ran[to]; !seen {
			ran[to] = true
		}
		if isCondition && ran[key] && (handle == "yes") != slices.Contains(yes, key) {
			ran[to] = false
			heldBy[to] = append(heldBy[to], key)
		}
	}
	return ran, heldBy
}

// Preview, simulate and a live run agree on every step of any graph, a run
// that waited in between included, and no step runs without a way to it.
func TestStepsReached_PreviewSimulateAndLiveAgree(t *testing.T) {
	const graphs = 3000
	skippedBehind, doesMore, doesLess := 0, 0, 0
	for seed := range int64(graphs) {
		lines, yes := randomGraph(rand.New(rand.NewSource(seed)))
		name := fmt.Sprintf("graph %d %v, yes %v", seed, lines, yes)
		trigger := reachTrigger(yes...)
		acts, steps := previewTrace(t, reachGraph(t, lines...), trigger)

		live := newReachRun(t, reachGraph(t, lines...), automationdom.ModeLive, trigger).execute(t)
		simulate := newReachRun(t, reachGraph(t, lines...), automationdom.ModeSimulate, trigger).execute(t)
		capped := reachGraph(t, lines...)
		capped.MaxChangesPerRun = 1
		waited := newReachRun(t, capped, automationdom.ModeLive, trigger).execute(t)
		if waited.store.run.Status == automationdom.RunStatusPaused {
			waited.resume(t)
		}
		for mode, r := range map[string]*reachRun{"live": live, "simulate": simulate, "live, waited": waited} {
			if got, want := r.acts.sorted(), acts.sorted(); got != want {
				t.Fatalf("%s\n%s: [%s], preview: [%s]", name, mode, got, want)
			}
			for _, st := range r.store.steps {
				if p := steps[st.NodeKey]; st.InCount != p.In || !maps.Equal(st.Skipped, p.Skipped) {
					t.Fatalf("%s\n%s: step %s in %d skipped %v, preview in %d skipped %v", name, mode, st.NodeKey, st.InCount, st.Skipped, p.In, p.Skipped)
				}
			}
		}

		// A live run does more than before this rule for one reason only:
		// the step was held back by conditions that are not asked any more,
		// because the way to them was not taken.
		before, heldBy := ranBefore(lines, yes)
		more, less := false, false
		for _, st := range live.store.steps {
			ran := st.Status == automationdom.NodeRunStatusCompleted
			less = less || (before[st.NodeKey] && !ran)
			if !ran || before[st.NodeKey] {
				continue
			}
			more = true
			for _, c := range heldBy[st.NodeKey] {
				if live.status(c) != automationdom.NodeRunStatusSkipped {
					t.Fatalf("%s\nstep %s runs now; before, %s held it back, which is still asked", name, st.NodeKey, c)
				}
			}
		}
		if more {
			doesMore++
		}
		if less {
			doesLess++
		}

		// Worked out without the rule under test: a step that ran has a line
		// from a step that ran, and no condition that ran said otherwise.
		answer := func(from string) (key string, taken bool) {
			key, handle, isCondition := strings.Cut(from, ":")
			return key, !isCondition || (handle == "yes") == slices.Contains(yes, key)
		}
		for _, st := range live.store.steps {
			ways, refused := 0, false
			for _, l := range lines {
				from, to, _ := strings.Cut(l, ">")
				key, taken := answer(from)
				if to != st.NodeKey || live.status(key) != automationdom.NodeRunStatusCompleted {
					continue
				}
				if taken {
					ways++
				} else {
					refused = true
				}
			}
			ran := st.Status == automationdom.NodeRunStatusCompleted
			if want := st.NodeType == automationdom.NodeTypeTrigger || (ways > 0 && !refused); ran != want {
				t.Fatalf("%s\nstep %s ran: %v, want %v", name, st.NodeKey, ran, want)
			}
			if !ran && ways == 0 && !refused {
				skippedBehind++
			}
		}
	}
	t.Logf("%d graphs: %d do less than before, %d do more", graphs, doesLess, doesMore)
	if doesMore == 0 || doesMore > doesLess {
		t.Errorf("%d graphs do more and %d do less than before; more is the rare case", doesMore, doesLess)
	}
	if skippedBehind < graphs/10 {
		t.Fatalf("only %d steps stood behind a skipped step; the graphs do not test it", skippedBehind)
	}
}
