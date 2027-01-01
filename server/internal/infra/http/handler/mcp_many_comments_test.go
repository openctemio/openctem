package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const toolComment = "add_finding_comment"

var commentPerms = []string{"findings:read", "findings:comment"}

// commentsOf is a fakeCommenter for several findings.
type commentsOf struct {
	*fakeCommenter
	clientOn map[string]bool // findings whose client the caller is
	fails    map[string]error
	outcomes map[string]*vulnerability.AIOutcome
	took     func()
}

func (c *commentsOf) CommentVisibilityFor(ctx context.Context, tenantID, id, user string, admin bool, requested string) (bool, vulnerability.CommentVisibility, error) {
	if c.clientOn[id] {
		return true, vulnerability.CommentVisibilityClient, nil
	}
	return c.fakeCommenter.CommentVisibilityFor(ctx, tenantID, id, user, admin, requested)
}

func (c *commentsOf) AddFindingCommentWithInput(ctx context.Context, in finding.AddFindingCommentInput) (*vulnerability.FindingComment, error) {
	if err := c.fails[in.FindingID]; err != nil {
		return nil, err
	}
	c.took()
	made, err := c.fakeCommenter.AddFindingCommentWithInput(ctx, in)
	if err == nil {
		made.SetAIOutcome(c.outcomes[in.FindingID])
	}
	return made, err
}

func newCommentsBench(t *testing.T, n int) (*manyBench, *commentsOf) {
	t.Helper()
	b := newManyBench(t, n)
	b.tool = toolComment
	c := &commentsOf{fakeCommenter: &fakeCommenter{}, clientOn: map[string]bool{}, fails: map[string]error{}}
	c.took = func() { b.now = b.now.Add(b.takes) }
	b.h.comments = c
	return b, c
}

func commentsArgs(entries ...string) string {
	return `{"comments":[` + strings.Join(entries, ",") + `]}`
}

func commentEntry(id, content, extra string) string {
	return fmt.Sprintf(`{"finding_id":%q,"content":%q%s}`, id, content, extra)
}

// left maps each finding that was left to why.
func left(out map[string]any) map[string]string {
	m := map[string]string{}
	list, _ := out["unchanged"].([]any)
	for _, e := range list {
		r := e.(map[string]any)
		m[r["finding_id"].(string)] = r["why"].(string) + ": " + r["message"].(string)
	}
	return m
}

// Each comment of a list is written with its own text and result; one that
// cannot be written leaves the others and says why.
func TestManyComments_EachOnItsOwn(t *testing.T) {
	b, c := newCommentsBench(t, 5)
	gone, broken := shared.NewID().String(), b.ids[4]
	c.fails[broken] = errors.New("down")
	out, text, isErr := b.call(t, commentPerms, commentsArgs(
		commentEntry(b.ids[0], "real one", `,"result":"real","known_by":"code"`),
		commentEntry(gone, "nowhere", ""),
		commentEntry(b.ids[1], "who decides", `,"result":"needs_person","needs":["sign_in"]`),
		commentEntry(b.ids[2], "only a note", ""),
		commentEntry(broken, "fails", "")))
	if isErr || out["state"] != answerPartlyDone || out["done"] != float64(3) || len(c.added) != 3 {
		t.Fatalf("%d written: %s", len(c.added), text)
	}
	for i, want := range []struct{ id, content, result string }{{b.ids[0], "real one", "real"}, {b.ids[1], "who decides", "needs_person"}, {b.ids[2], "only a note", ""}} {
		in, got := c.added[i], ""
		if in.Conclusion != nil {
			got = string(in.Conclusion.Result)
		}
		if in.FindingID != want.id || in.Content != want.content || got != want.result || in.OnceWithin != mcpRepeatWindow || in.ConnectionID.String() != wtGrant || in.Visibility != "team" {
			t.Errorf("row %d written as %+v, want %+v", i, in, want)
		}
	}
	why := left(out)
	if len(why) != 2 || !strings.HasPrefix(why[gone], mcpErrNotFound) || why[broken] == "" || strings.Contains(text, "down") {
		t.Errorf("left: %v in %s", why, text)
	}
	list, _ := out["changed"].([]any)
	if len(list) != 3 || list[0].(map[string]any)["result"] != "real" || list[0].(map[string]any)["comment_id"] == "" {
		t.Errorf("written: %v", list)
	}
	// None of them: nothing changed is said.
	if out, text, _ := b.call(t, commentPerms, commentsArgs(commentEntry(gone, "a", ""), commentEntry(shared.NewID().String(), "b", ""))); out["state"] != answerNothingChanged {
		t.Errorf("none: %s", text)
	}
}

// Each row says which result stands, and the sentence counts those where it is
// not the new one.
func TestManyComments_SayWhichResultStands(t *testing.T) {
	b, c := newCommentsBench(t, 2)
	was := &vulnerability.FindingAICheck{AIConclusion: vulnerability.AIConclusion{Result: vulnerability.AIResultReal, KnownBy: "version"}, At: time.Now()}
	c.outcomes = map[string]*vulnerability.AIOutcome{
		b.ids[0]: {Kept: "yours"},
		b.ids[1]: {Kept: aiKeptEarlier, Disputed: true, Current: was},
	}
	says := `,"result":"false_positive","known_by":"setting"`
	out, text, isErr := b.call(t, commentPerms, commentsArgs(commentEntry(b.ids[0], "a", says), commentEntry(b.ids[1], "b", says)))
	rows, _ := out["changed"].([]any)
	if isErr || len(rows) != 2 || !strings.Contains(text, "On 1 of them the earlier result stays") || !strings.Contains(text, "On 1 the results contradict") {
		t.Fatalf("%s", text)
	}
	first, second := rows[0].(map[string]any), rows[1].(map[string]any)
	current, _ := second["current"].(map[string]any)
	if first["result_kept"] != "yours" || first["current"] != nil || second["result_kept"] != aiKeptEarlier || second["disputed"] != true || current["result"] != "real" {
		t.Errorf("%v", rows)
	}
}

// What is not well formed is refused before the first comment is written, and
// the refusal names the finding.
func TestManyComments_RefusedWhole(t *testing.T) {
	b, c := newCommentsBench(t, 2)
	ok := commentEntry(b.ids[0], "fine", "")
	many := make([]string, 51)
	for i := range many {
		many[i] = commentEntry(shared.NewID().String(), "x", "")
	}
	for name, e := range map[string]struct{ args, want string }{
		"twice":              {commentsArgs(ok, commentEntry(strings.ToUpper(b.ids[0]), "again", "")), b.ids[0] + " is named twice"},
		"needs without":      {commentsArgs(ok, commentEntry(b.ids[1], "x", `,"needs":["sign_in"]`)), b.ids[1]},
		"result without":     {commentsArgs(ok, commentEntry(b.ids[1], "x", `,"result":"needs_person"`)), b.ids[1]},
		"no known_by":        {commentsArgs(ok, commentEntry(b.ids[1], "x", `,"result":"real"`)), b.ids[1]},
		"no content":         {commentsArgs(ok, commentEntry(b.ids[1], " ", "")), b.ids[1]},
		"hidden characters":  {commentsArgs(ok, commentEntry(b.ids[1], "a\u202eb", "")), b.ids[1]},
		"no finding":         {commentsArgs(ok, commentEntry("x", "y", "")), "finding_id must be a finding UUID"},
		"an audience":        {commentsArgs(ok, commentEntry(b.ids[1], "x", `,"visibility":"client"`)), "alone"},
		"a field of its own": {commentsArgs(ok, commentEntry(b.ids[1], "x", `,"status":"confirmed"`)), "finding_id, content, result, known_by, needs and new_evidence"},
		"folded name in one": {commentsArgs(commentEntry(b.ids[1], "x", `,"Visibility":"client"`)), "finding_id, content, result, known_by, needs and new_evidence"},
		"not an object":      {`{"comments":["x"]}`, "comments"},
		"not a list":         {`{"comments":"x"}`, "comments"},
		"empty":              {`{"comments":[]}`, "1 to 50"},
		"too many":           {commentsArgs(many...), "1 to 50"},
		"both shapes":        {`{"finding_id":"` + b.ids[0] + `","comments":[` + ok + `]}`, "not both"},
		"audience for all":   {`{"visibility":"client","comments":[` + ok + `]}`, "not both"},
		"neither":            {`{}`, "finding_id must be a finding UUID"},
	} {
		if _, text, isErr := b.call(t, commentPerms, e.args); !isErr || !strings.Contains(text, e.want) {
			t.Errorf("%s: %v %s, want %q", name, isErr, text, e.want)
		}
	}
	if len(c.added) != 0 {
		t.Errorf("%d written by refused calls", len(c.added))
	}
}

// A list never speaks to a campaign's client, whoever calls.
func TestManyComments_NeverToAClient(t *testing.T) {
	b, c := newCommentsBench(t, 2)
	c.clientOn[b.ids[0]] = true
	out, text, _ := b.call(t, commentPerms, commentsArgs(commentEntry(b.ids[0], "hello", ""), commentEntry(b.ids[1], "note", "")))
	if len(c.added) != 1 || c.added[0].FindingID != b.ids[1] || !strings.Contains(left(out)[b.ids[0]], "alone") {
		t.Errorf("%d written: %s", len(c.added), text)
	}
	// Alone, with the audience named, it is written.
	if _, text, isErr := b.call(t, commentPerms, `{"finding_id":"`+b.ids[0]+`","content":"hello","visibility":"client"}`); isErr || len(c.added) != 2 || c.added[1].Visibility != "client" {
		t.Errorf("alone: %s", text)
	}
}

// A list needs the right of one comment, counts a record for each and is
// refused where somebody wants to be asked; a list of one is a single comment.
func TestManyComments_AreCountedAndAskedAsSingleOnes(t *testing.T) {
	b, c := newCommentsBench(t, 3)
	rows := []string{}
	for _, id := range b.ids {
		rows = append(rows, commentEntry(id, "note", ""))
	}
	counter := &countingRecords{}
	b.h.SetActRecordLimit(counter)
	if _, text, isErr := b.call(t, commentPerms, commentsArgs(rows...)); isErr || len(c.added) != 3 || counter.n != 3 {
		t.Fatalf("counted %v: %s", counter.n, text)
	}
	if b.h.toolNamed(toolComment).perms()[0] != string(permission.FindingsComment) || b.h.toolNamed(toolComment).more != nil {
		t.Error("a list needs more than the right of one comment")
	}

	b.asks = true
	if _, text, isErr := b.call(t, commentPerms, commentsArgs(rows...)); !isErr || !strings.Contains(text, "Send one comment in each call") || !strings.Contains(text, "Do not collect links") || b.conf.asked() != 0 {
		t.Errorf("asking, a list: %s", text)
	}
	if _, text, isErr := b.call(t, commentPerms, commentsArgs(rows[0])); isErr || b.conf.asked() != 1 || !strings.Contains(text, statusConfirmationRequired) {
		t.Errorf("asking, a list of one: %s", text)
	}
	b.asks = false
	b.policy = tenant.MCPSettings{Acts: map[string]string{string(aiact.GroupBulk): string(aiact.WayNever)}}
	if _, text, isErr := b.call(t, commentPerms, commentsArgs(rows...)); !isErr || !strings.Contains(text, "one record in each call") {
		t.Errorf("no changes of many: %s", text)
	}
	if _, text, isErr := b.call(t, commentPerms, commentsArgs(rows[0])); isErr {
		t.Errorf("no changes of many, one: %s", text)
	}
}

// The list answers before the request times out and names what it left.
func TestManyComments_AnswerInTime(t *testing.T) {
	b, c := newCommentsBench(t, 5)
	b.now, b.takes = time.Now(), 8*time.Second
	b.h.listClock = func() time.Time { return b.now }
	rows := []string{}
	for _, id := range b.ids {
		rows = append(rows, commentEntry(id, "note", ""))
	}
	var timed, sent bool
	b.h.gatherNotices = func(ctx context.Context) (context.Context, func()) {
		_, timed = ctx.Deadline()
		return ctx, func() { sent = true }
	}
	out, text, _ := b.call(t, commentPerms, commentsArgs(rows...))
	if timed || !sent {
		t.Errorf("notices: under the time limit %t, sent %t", timed, sent)
	}
	if len(c.added) != 3 || strings.Count(text, leftNotReached) != 2 || out["state"] != answerPartlyDone || !strings.Contains(text, "Send those again") {
		t.Errorf("%d written: %s", len(c.added), text)
	}
}

// The trail names the findings of a list and never what was written on them.
func TestManyComments_TheTrailHasNoText(t *testing.T) {
	const free = "customer text that must not be kept"
	id := shared.NewID().String()
	got := sanitizeMCPArgs([]string{"comments"}, json.RawMessage(commentsArgs(commentEntry(id, free, `,"result":"real","known_by":"code"`))))
	blob, _ := json.Marshal(got)
	if strings.Contains(string(blob), free) || !strings.Contains(string(blob), id) || len(slices.Collect(maps.Keys(got))) != 1 {
		t.Errorf("trail: %s", blob)
	}
}
