package handler

// Several comments in one call of add_finding_comment (docs/specs/ai-acts.md,
// R12c). Each row goes through the checks of a single comment (writeComment).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	argComments = "comments"
	argContent  = "content"
	maxComments = 50

	leftAlone = "send_alone"
)

// normalizeComments refuses what is no list of comments, and turns a list of
// one into the single form, so that both have one page and one digest. Names
// inside an entry are checked here, as strictArgs does for the outer ones.
func normalizeComments(args map[string]any) error {
	given, ok := args[argComments]
	if !ok {
		return nil
	}
	for _, single := range []string{argFindingID, argContent, fieldCommentVisibility, argCommentResult, argCommentNeeds, argCommentKnownBy, argCommentNewEvidence} {
		if _, both := args[single]; both {
			return errors.New("invalid arguments: give comments, or finding_id and content with what belongs to them, not both")
		}
	}
	list, ok := given.([]any)
	if !ok || len(list) == 0 || len(list) > maxComments {
		return fmt.Errorf("invalid arguments: comments is a list of 1 to %d comments", maxComments)
	}
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			return errors.New("invalid arguments: each of comments is an object with finding_id and content")
		}
		for name := range m {
			if !slices.Contains([]string{argFindingID, argContent, argCommentResult, argCommentNeeds, argCommentKnownBy, argCommentNewEvidence}, name) {
				return errors.New("invalid arguments: each of comments takes finding_id, content, result, known_by, needs and new_evidence; a comment that a campaign's client reads is sent alone")
			}
		}
	}
	if len(list) == 1 {
		delete(args, argComments)
		for name, v := range list[0].(map[string]any) { //nolint:forcetypeassert // checked above
			args[name] = v
		}
	}
	return nil
}

// namedComments is how many findings a call comments on.
func namedComments(raw json.RawMessage) int {
	var a struct {
		Comments []json.RawMessage `json:"comments"`
	}
	_ = json.Unmarshal(raw, &a) // a call that cannot be read is refused later
	return len(a.Comments)
}

// parseComments reads a call of either shape. Nothing of a list that is not
// well formed is written.
func parseComments(raw json.RawMessage) ([]addCommentArgs, error) {
	a, err := readCommentArgs(raw)
	if err != nil {
		return nil, err
	}
	if len(a.Comments) == 0 {
		err := a.check()
		return []addCommentArgs{a}, err
	}
	seen := map[string]bool{}
	for i := range a.Comments {
		c := &a.Comments[i]
		if err := c.check(); err != nil {
			if _, bad := shared.IDFromString(c.FindingID); bad != nil {
				return nil, err
			}
			return nil, toolInputError{"the comment on " + c.FindingID + ": " + err.Error() + "; nothing was written"}
		}
		if seen[c.FindingID] {
			return nil, toolInputError{"the finding " + c.FindingID + " is named twice; nothing was written"}
		}
		seen[c.FindingID] = true
	}
	return a.Comments, nil
}

// writeComments writes each comment of a list on its own: one that cannot be
// written leaves the others, and every finding named is in the answer.
func (h *MCPHandler) writeComments(ctx context.Context, tenantID string, comments []addCommentArgs) map[string]any {
	gather, over := h.gatherNotices, h.listBudget(ctx)
	if gather == nil {
		gather = finding.GatherStatusNotices
	}
	// A started comment is finished even when the application hangs up. People
	// hear once about the list, after it and on a context without its limit.
	ctx, send := gather(context.WithoutCancel(ctx))
	defer send()
	ctx, cancel := context.WithTimeout(ctx, statusListTimeout)
	defer cancel()
	done, left := []map[string]any{}, []statusUnchanged{}
	notReached, earlier, disputed := 0, 0, 0
	for _, a := range comments {
		if over() {
			notReached++
			left = append(left, statusUnchanged{a.FindingID, leftNotReached, msgNotReached})
			continue
		}
		c, code, err := h.writeComment(ctx, tenantID, a)
		if err != nil {
			e := classifyMCPError(err)
			if code == "" {
				code = e.Code
				h.logger.Warn("mcp comment of a list not written", "finding_id", a.FindingID, "error", logger.SanitizeError(err))
			}
			left = append(left, statusUnchanged{a.FindingID, code, e.Message})
			continue
		}
		row, _ := commentRow(a, c)
		if o := c.AIOutcome(); o != nil && a.conclusion != nil {
			if o.Kept == aiKeptEarlier {
				earlier++
			}
			if o.Disputed {
				disputed++
			}
		}
		done = append(done, row)
	}
	state, say := answerDone, fmt.Sprintf(sayDone+"%d comments are on their findings. No status changed.", len(done))
	switch {
	case len(done) == 0:
		state, say = answerNothingChanged, fmt.Sprintf(sayNotDone+"None of the %d comments was written; unchanged says why for each.", len(left))
	case len(left) > 0:
		state, say = answerPartlyDone, fmt.Sprintf(sayPartlyDone+"%d of %d comments were written and %d were not; unchanged says why for each.",
			len(done), len(comments), len(left))
	}
	if earlier > 0 {
		say += fmt.Sprintf(" On %d of them the earlier result stays; current says which.", earlier)
	}
	if disputed > 0 {
		say += fmt.Sprintf(" On %d the results contradict each other. A person decides.", disputed)
	}
	if notReached > 0 {
		say += fmt.Sprintf(sayNotReached, notReached)
	}
	return answered(map[string]any{"done": len(done), fieldListChanged: done, fieldListUnchanged: left}, state, say)
}

// listBudget says when a list stops starting changes, clearly before the
// request in ctx times out.
func (h *MCPHandler) listBudget(ctx context.Context) (over func() bool) {
	now := h.listClock
	if now == nil {
		now = time.Now
	}
	budget := statusListBudget
	if end, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(end)*2/3)
	}
	start := now()
	return func() bool { return now().Sub(start) >= budget }
}
