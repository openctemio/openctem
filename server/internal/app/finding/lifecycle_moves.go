package finding

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	lc "github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The organization's finding lifecycle on the status paths
// (docs/rfcs/RFC-110-tenant-lifecycles.md). The platform engine decides
// first; the scheme selected for the finding can only narrow that decision
// (findinglifecycle.EvaluateMove). A sub-status changes only here, as a
// decided move, and the move is kept on the timeline with the lifecycle
// version that decided it.

// LifecycleSchemes returns a tenant's published lifecycle schemes
// (*findinglifecycle app Service); none means the system lifecycle.
type LifecycleSchemes interface {
	Candidates(ctx context.Context, tenantID shared.ID) ([]lc.Candidate, error)
}

// SetLifecycles wires the organization lifecycles. Without it every move
// is decided by the platform alone and no sub-status can be set.
func (s *VulnerabilityService) SetLifecycles(l LifecycleSchemes) { s.lifecycles = l }

func (s *VulnerabilityService) lifecycleCandidates(ctx context.Context, tenantID shared.ID) ([]lc.Candidate, error) {
	if s.lifecycles == nil {
		return nil, nil
	}
	return s.lifecycles.Candidates(ctx, tenantID)
}

// lifecycleActor is the engine actor plus the finding permissions the
// caller holds, for require_permission guards. Delegated actors (a
// workflow, a ticket) hold no person's permissions.
func lifecycleActor(ctx context.Context, a vulnerability.TransitionActor) lc.Actor {
	out := lc.Actor{TransitionActor: a}
	if a.Kind == vulnerability.TransitionActorWorkflow || a.Kind == vulnerability.TransitionActorTicket {
		return out
	}
	for _, p := range lc.GuardPermissions() {
		if shared.CallerHasPermission(ctx, p) {
			out.Permissions = append(out.Permissions, p)
		}
	}
	return out
}

// lifecycleFacts is what the tenant layer reads about a finding.
func lifecycleFacts(f *vulnerability.Finding, facts vulnerability.TransitionFacts) lc.Facts {
	out := lc.Facts{
		TransitionFacts: facts, ClosureReason: f.ClosureReason(),
		FindingType: string(f.FindingType()), ToolName: f.ToolName(),
	}
	if id := f.SubStatusID(); id != nil {
		out.SubStatus = *id
	}
	return out
}

// lifecycleDecision decides moving f to target for actor under the scheme
// selected from cands (nil cands: the platform alone).
func lifecycleDecision(cands []lc.Candidate, f *vulnerability.Finding, facts vulnerability.TransitionFacts,
	a lc.Actor, target lc.Target,
) (lc.Decision, *lc.Compiled) {
	lf := lifecycleFacts(f, facts)
	scheme := lc.SelectScheme(cands, lf.ConditionFacts())
	return lc.EvaluateMove(scheme, lf, a, target), scheme
}

// ErrLifecycleMove is a move the organization's lifecycle refuses.
var ErrLifecycleMove = fmt.Errorf("%w: the organization's finding lifecycle does not allow this move", shared.ErrValidation)

// approvalMoveError decides an approval decision's move again from where f
// is now, with person (the one who requests or decides, the caller of ctx)
// as the actor: the platform engine and the organization's lifecycle
// (cands; nil = the platform alone). Every approval path uses it (one
// request, a group, the sole member's own approval), so a lifecycle that
// stopped allowing the move, or does not let this person make it, refuses
// it on every path alike. nil when the move may go ahead.
func approvalMoveError(ctx context.Context, cands []lc.Candidate, f *vulnerability.Finding,
	person shared.ID, status vulnerability.FindingStatus,
) error {
	return requestMoveError(cands, f, transitionFactsOf(f),
		lifecycleActor(ctx, personActor(person, TransitionPermissions{Write: true})), status)
}

// requestMoveError is approvalMoveError for given facts and actor.
func requestMoveError(cands []lc.Candidate, f *vulnerability.Finding, facts vulnerability.TransitionFacts,
	actor lc.Actor, status vulnerability.FindingStatus,
) error {
	d, _ := lifecycleDecision(cands, f, facts, actor, lc.Target{Status: status})
	for _, b := range d.Blocked {
		if msg, ok := lifecycleBlockMessage(b); ok {
			return fmt.Errorf("%w: %s", ErrLifecycleMove, msg)
		}
	}
	if d.Mode != vulnerability.TransitionRequest || !d.Allowed {
		return fmt.Errorf("%w: cannot transition from %s to %s", shared.ErrValidation, f.Status(), status)
	}
	return nil
}

// vexRequestFacts are the facts a VEX statement's request about f is judged on.
func vexRequestFacts(f *vulnerability.Finding) vulnerability.TransitionFacts {
	facts := transitionFactsOf(f)
	facts.VEXRequest = true
	return facts
}

// RefusedVEXRequests returns which of the tenant's findings ids no person
// could approve a false positive for now, because the organization's lifecycle
// has no such move. The platform's own conditions are part of the statements
// that make the requests. A guard that asks for a permission refuses nobody
// here: whether somebody holds it is decided when they approve.
func (s *VulnerabilityService) RefusedVEXRequests(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]bool, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	cands, err := s.lifecycleCandidates(ctx, tenantID)
	if err != nil || len(cands) == 0 {
		return nil, err
	}
	anyone := lc.Actor{
		TransitionActor: personActor(shared.NewID(), TransitionPermissions{Write: true}),
		Permissions:     lc.GuardPermissions(),
	}
	out := map[shared.ID]bool{}
	for chunk := range slices.Chunk(ids, refusedVEXBatch) {
		found, err := s.findingRepo.GetByIDs(ctx, tenantID, chunk)
		if err != nil {
			return nil, fmt.Errorf("read findings of a vex statement: %w", err)
		}
		for _, f := range found {
			err := requestMoveError(cands, f, vexRequestFacts(f), anyone, vulnerability.FindingStatusFalsePositive)
			if errors.Is(err, ErrLifecycleMove) {
				out[f.ID()] = true
			}
		}
	}
	return out, nil
}

// refusedVEXBatch is how many findings RefusedVEXRequests reads at once.
const refusedVEXBatch = 500

// lifecycleError maps a narrowed decision to the error a path answers with:
// first the platform's own errors (transitionError), then the
// organization's blocks, the longer note and the required fields. It returns
// the cleaned field values when the move may go ahead.
func lifecycleError(d lc.Decision, note string, fields map[string]string) (map[string]string, error) {
	// The organization's blocks are reported before the platform's mode
	// errors so a request or a picker is never offered for a move the
	// lifecycle refuses anyway.
	for _, b := range d.Blocked {
		if msg, ok := lifecycleBlockMessage(b); ok {
			return nil, fmt.Errorf("%w: %s", ErrLifecycleMove, msg)
		}
	}
	if err := transitionError(d.TransitionDecision, note); err != nil {
		return nil, err
	}
	if d.NoteMinLen > 0 && utf8.RuneCountInString(strings.TrimSpace(note)) < d.NoteMinLen {
		return nil, fmt.Errorf("%w: this move needs a note of at least %d characters", shared.ErrValidation, d.NoteMinLen)
	}
	return lc.CheckFields(d.Fields, fields)
}

func lifecycleBlockMessage(b vulnerability.TransitionBlock) (string, bool) {
	switch b.Code {
	case lc.BlockNotInLifecycle:
		return "the move is not part of the lifecycle", true
	case lc.BlockSameSubStatus:
		return "the finding already has this sub-status", true
	case lc.BlockClosureReasonChange:
		return "the sub-status belongs to another closure reason", true
	case lc.BlockPlatformSubStatus:
		return "that sub-status is set by the platform only", true
	case lc.BlockLifecyclePermission:
		return "the move needs one of " + b.Params["any_of"], true
	case lc.BlockActorKindDenied:
		return "this kind of actor (" + b.Params["kind"] + ") may not make the move", true
	}
	return "", false
}

// parseSubStatus reads an optional sub-status id from a request.
func parseSubStatus(raw string) (shared.ID, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return shared.ID{}, nil
	}
	id, err := shared.IDFromString(raw)
	if err != nil {
		return shared.ID{}, fmt.Errorf("%w: sub_status_id is not a valid id", shared.ErrValidation)
	}
	return id, nil
}

// lifecycleVersionOf is the timeline's record of which rules decided a
// move: the scheme version, or the platform lifecycle.
func lifecycleVersionOf(scheme *lc.Compiled) string {
	if scheme == nil {
		return vulnerability.PlatformLifecycleVersion
	}
	return fmt.Sprintf("lifecycle:%s@%d", scheme.Meta().VersionID, scheme.Meta().Version)
}

func sameID(a, b *shared.ID) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
