package handler

// get_status with kind retest: what became of the checks that request_retest
// started (docs/specs/ai-acts.md, R8k).

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/app/retest"
	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The endings of a check, and the one answer for every check that is not the
// person's to see. A running one has the code of request_retest.
const (
	retestFixed         = "fixed"
	retestStillThere    = "still_there"
	retestCouldNotCheck = "could_not_check"
)

// How long an application waits before it asks about a check again.
const (
	pollRetestSeconds     = 60
	pollSlowRetestSeconds = 300
	slowRetestAfter       = 10 * time.Minute
)

const nextRetestOpen = "A finding that is fixed here and still open by its finding_status waits for a person to confirm the fix."

// retestEndWhy says the reason of an ending in words. A code without words
// answers as retestNoAnswer.
var retestEndWhy = map[retestdom.ReasonCode]string{
	retestdom.ReasonMatchedElsewhere:     "its own address no longer shows it, but another address of the same target does",
	retestdom.ReasonVersionStillAffected: "the version that runs there is still an affected one",
	retestdom.ReasonUnreachable:          "the target did not answer",
	retestdom.ReasonBlocked:              "something blocked the check",
	retestdom.ReasonEdgeBlocked:          "a protection in front of the service answered instead of it",
	retestdom.ReasonAccessDenied:         "the server refused the page; a second refusal at least an hour later counts as fixed",
	retestdom.ReasonAuthChanged:          "the target asks for a sign-in now",
	retestdom.ReasonServerError:          "the target answered with a server error",
	retestdom.ReasonEndpointMismatch:     "the check did not ask the finding's own address",
	retestdom.ReasonNoEndpointProof:      "nothing shows that the check asked the finding's own address",
	retestdom.ReasonTemplateChanged:      "the check is not the one that found it",
	retestdom.ReasonSeenAfterCheck:       "a scan saw the finding again after the check",
	retestdom.ReasonNetworkPath:          "the check took another way through the network than the scan that found it",
	retestdom.ReasonNoResult:             "no answer came in time",
	retestdom.ReasonError:                "the tool could not run the check",
	retestdom.ReasonTemplateNotFound:     "the sensor does not have this check",
	retestdom.ReasonExcludedByPolicy:     "the sensor's safety rules never run this kind of check",
	retestdom.ReasonNoVerdict:            "the tool ended without an answer",
	retestdom.ReasonNotSent:              "this sensor cannot send this check",
	retestdom.ReasonCheckUncalibrated:    "this version of the organization's own check never found it, so finding nothing proves nothing",
	retestdom.ReasonVersionNotObserved:   "the version that runs there could not be read",
}

const retestNoAnswer = "the check gave no answer that proves anything"

// retestStateDTO is one check. Target and reason text come from a sensor and
// are not sent.
type retestStateDTO struct {
	ID            string     `json:"id"`
	State         string     `json:"state"`
	FindingID     string     `json:"finding_id,omitempty"`
	Code          string     `json:"code,omitempty"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
	FindingStatus string     `json:"finding_status,omitempty"`
}

// retestEnding is how a check ended, and the code of why. Only a proven fix
// is fixed.
func retestEnding(rt *retestdom.Retest) (state, code string) {
	if rt.Status != retestdom.StatusCompleted {
		return retestRunning, ""
	}
	switch rt.Outcome {
	case retestdom.OutcomeConfirmedFixed:
		return retestFixed, ""
	case retestdom.OutcomeStillVulnerable, retestdom.OutcomeStillExposedElsewhere:
		if retestEndWhy[rt.ReasonCode] == "" {
			return retestStillThere, ""
		}
		return retestStillThere, string(rt.ReasonCode)
	}
	if rt.ReasonCode == "" {
		return retestCouldNotCheck, string(retestdom.ReasonNoVerdict)
	}
	return retestCouldNotCheck, string(rt.ReasonCode)
}

func (h *MCPHandler) retestStatus(ctx context.Context, tenantID string, asked []string) (any, error) {
	if h.work.Retests == nil {
		return nil, toolInputError{"re-checks are not available on this server"}
	}
	ids, err := retestIDs(asked)
	if err != nil {
		return nil, err
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, toolInputError{msgInvalidTenant}
	}
	list, err := h.work.Retests.ListByIDs(ctx, tid, ids)
	if err != nil {
		return nil, err
	}
	stored, findings := make(map[shared.ID]*retestdom.Retest, len(list)), make([]shared.ID, 0, len(list))
	for _, rt := range list {
		stored[rt.ID] = rt
		findings = append(findings, rt.FindingID)
	}
	seen, err := h.findings.GetFindingsWithScope(ctx, tenantID, findings, actingUser(ctx), callerIsAdmin(ctx))
	if err != nil {
		return nil, err
	}
	rows, why, left, newest, open := make([]retestStateDTO, 0, len(ids)), map[string]string{}, 0, time.Time{}, false
	for _, id := range ids {
		row := retestStateDTO{ID: id.String(), State: retestGone}
		rt := stored[id]
		if rt == nil || seen[rt.FindingID] == nil {
			rows = append(rows, row)
			continue
		}
		f := seen[rt.FindingID]
		if err := h.checkFindingAI(ctx, tenantID, f); err != nil {
			var kept mcpRestrictedError
			//errmap:ok a finding kept away from AI answers like one that is not there; any other error goes on
			if !errors.As(err, &kept) && !errors.Is(err, shared.ErrNotFound) {
				return nil, err
			}
			rows = append(rows, row)
			continue
		}
		row.State, row.Code = retestEnding(rt)
		row.FindingID, row.FinishedAt, row.FindingStatus = rt.FindingID.String(), rt.CompletedAt, string(f.Status())
		if row.State == retestRunning {
			left++
			if rt.CreatedAt.After(newest) {
				newest = rt.CreatedAt
			}
		}
		open = open || (row.State == retestFixed && f.Status().IsOpen())
		if row.Code != "" {
			if why[row.Code] = retestEndWhy[retestdom.ReasonCode(row.Code)]; why[row.Code] == "" {
				why[row.Code] = retestNoAnswer
			}
		}
		rows = append(rows, row)
	}
	out := map[string]any{fieldKind: statusKindRetest, findingPartRetests: rows, "left_running": left}
	if len(why) > 0 {
		out["why"] = why
	}
	if open {
		out[answerNext] = nextRetestOpen
	}
	if left > 0 {
		out[fieldPollAfter] = pollRetestSeconds
		if time.Since(newest) >= slowRetestAfter {
			out[fieldPollAfter] = pollSlowRetestSeconds
		}
	}
	return out, nil
}

func retestIDs(asked []string) ([]shared.ID, error) {
	if len(asked) == 0 || len(asked) > retest.MaxBulkRetest {
		return nil, toolInputError{fmt.Sprintf("ids must name 1 to %d re-checks, by their retest_id", retest.MaxBulkRetest)}
	}
	ids, had := make([]shared.ID, 0, len(asked)), make(map[shared.ID]bool, len(asked))
	for _, s := range asked {
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, toolInputError{"ids must be UUIDs, the retest_id of each re-check"}
		}
		if !had[id] {
			had[id] = true
			ids = append(ids, id)
		}
	}
	return ids, nil
}
