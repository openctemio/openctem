package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
)

// A press for some records of a change (docs/specs/agent-press.md): the person
// ticks them on the page, and each is compared by itself with what was shown.

// errUnknownRecords: the press names records that the change does not have, or
// none, or less than all of a change that is made as one.
var errUnknownRecords = fmt.Errorf("%w: the records chosen are not those of this change", shared.ErrValidation)

// pressPick is what a press carries out of a change.
type pressPick struct {
	// chosen are the ids the person ticked, kept in the history; nil for a
	// change that is made as one.
	chosen []string
	// items are the chosen records as they were shown.
	items []ChangeItem
	// run are those that are still as shown; nil for all stored records.
	run []ChangeItem
	// skipped are the records that stay as they are, with why.
	skipped []ChangeResult
}

// records is what the press counts: those the person ticked.
func (p pressPick) records(tool *mcpTool, args json.RawMessage) int {
	if p.chosen != nil {
		return len(p.chosen)
	}
	return tool.count(args)
}

// chosenItems reads which records the press is for. records nil is all.
func chosenItems(v *mcpoauthapp.ConfirmationView, tool *mcpTool, records []string) (pressPick, error) {
	var pick pressPick
	if tool.plan == nil {
		if records != nil {
			return pick, errUnknownRecords
		}
		return pick, nil
	}
	items, err := storedItems(v.Items)
	if err != nil {
		return pick, err
	}
	ids := itemIDs(items)
	if records == nil {
		records = ids
	}
	seen := map[string]bool{}
	for _, id := range records {
		if seen[id] || !slices.Contains(ids, id) {
			return pick, errUnknownRecords
		}
		seen[id] = true
	}
	if len(records) == 0 || (!tool.byRecord && len(records) != len(ids)) {
		return pick, errUnknownRecords
	}
	if !tool.byRecord || len(ids) < 2 {
		return pick, nil
	}
	for _, it := range items {
		if seen[it.ID] {
			pick.items, pick.chosen = append(pick.items, it), append(pick.chosen, it.ID)
		} else {
			pick.skipped = append(pick.skipped, ChangeResult{ID: it.ID, Outcome: outcomeLeftOut, Code: leftNotChosen})
		}
	}
	return pick, nil
}

// pressChosen is pressCheck for the records of pick. A record that is as shown
// runs; another stays as it is and is named. The whole change stops, and is
// shown again, when none can run, or when it now has a consequence that was
// not shown or can no longer be undone.
func (h *MCPHandler) pressChosen(ctx context.Context, v *mcpoauthapp.ConfirmationView, tool *mcpTool, pick *pressPick) (stepup.Tier, error) {
	if pick.chosen == nil {
		return h.pressCheck(ctx, v, tool)
	}
	shown, err := shownView(v.SummaryParams)
	if err != nil {
		return "", err
	}
	now := &actProposal{Tool: tool, Args: v.Args, Digest: v.ArgsDigest}
	if err := h.plan(ctx, v.TenantID.String(), now, pick.chosen, nil); err != nil {
		return h.pressCheck(ctx, v, tool) // says why, as for the whole change
	}
	after, err := shownView(now.Message.Params)
	if err != nil {
		return "", err
	}
	newFollow := slices.ContainsFunc(after.Follows, func(f string) bool { return !slices.Contains(shown.Follows, f) })
	lostUndo := shown.Undo != undoNo && after.Undo != shown.Undo
	var run []ChangeItem
	var kept []ChangeResult
	for _, was := range pick.items {
		i := slices.IndexFunc(now.Items, func(x ChangeItem) bool { return x.ID == was.ID })
		if i >= 0 && sameItem(was, now.Items[i]) {
			run = append(run, was)
			continue
		}
		c := ChangeResult{ID: was.ID, Outcome: outcomeLeftOut, Code: leftChanged}
		if l := slices.IndexFunc(now.Left, func(x ChangeResult) bool { return x.ID == was.ID }); l >= 0 {
			c.Code = now.Left[l].Code
		}
		kept = append(kept, c)
	}
	if len(run) == 0 || newFollow || lostUndo {
		return h.pressCheck(ctx, v, tool)
	}
	pick.run, pick.skipped = run, append(pick.skipped, kept...)
	return now.SignIn, nil
}

func sameItem(a, b ChangeItem) bool {
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}
