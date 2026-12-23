package scan

// A scan's rule that chooses assets (docs/specs/scan-asset-selection.md).
//
// The rule is resolved once per run, before the approval rules read the scan's
// targets, and every later step of that run uses the same list. It is resolved
// as the scan's owner, in the data scope they hold at that moment, whoever
// starts the run; a person who starts it with less access gets fewer targets,
// and learns only how many were left out. The matches are then dispatched by
// asset id through the one target gate, like group members: the rule
// authorizes nothing.
//
// Everything that cannot be decided refuses the run: no owner, an owner who is
// not an active member or may not read assets, a rule that cannot be read or
// names a record that is gone, more matches than one resolution holds.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/actscope"
	selectionapp "github.com/openctemio/openctem/server/internal/app/assetselection"
	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetselection"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SelectionResolver resolves a rule as a stored person
// (*assetselection.Service).
type SelectionResolver interface {
	ResolveAs(ctx context.Context, tenantID, userID shared.ID, sel *assetselection.Selection) (selectionapp.Members, error)
}

// SelectionMarks keeps since when a scan's rule has matched nothing
// (*postgres.ScanRepository).
type SelectionMarks interface {
	SetSelectionEmpty(ctx context.Context, tenantID, scanID shared.ID, empty bool, at time.Time) error
}

// SetAssetSelections wires the rules that choose a scan's targets.
func (s *Service) SetAssetSelections(r SelectionResolver, m SelectionMarks) {
	s.selections, s.selectionMarks = r, m
}

// CodeSelectionNoMatch refuses a run whose rule matches nothing and that has
// no other target. The resolver's own codes are selectionapp.Code*.
const CodeSelectionNoMatch = "SELECTION_NO_MATCH"

var (
	errSelectionNoMatch = shared.NewDomainError(CodeSelectionNoMatch,
		"No asset matches this scan's selection now, and the scan has no other target. The next run looks again.", shared.ErrValidation)
	errSelectionUnreadable = shared.NewDomainError(selectionapp.CodeInvalid,
		"This scan's selection by tag or filter could not be read, so nothing was scanned. Edit the scan and choose its targets again.", shared.ErrValidation)
	errSelectionUnavailable = errors.New("asset selections are not configured; nothing dispatched")
)

// RunSelection is what a run records about its rule.
type RunSelection struct {
	// Rule is the stored rule, Digest names its content, OwnerID is who it
	// was resolved as.
	Rule    string `json:"rule"`
	Digest  string `json:"digest"`
	OwnerID string `json:"owner_id"`
	// Matched assets, without the archived ones; Withheld of them are outside
	// the data scope of the person who started the run.
	Matched  int `json:"matched"`
	Archived int `json:"archived"`
	Withheld int `json:"withheld"`
	// AssetsSHA is the SHA-256 of the matched asset ids, sorted, one a line.
	AssetsSHA string `json:"assets_sha256"`
}

// runSelection is a rule resolved for one run.
type runSelection struct {
	members []groupScanMember
	record  RunSelection
}

type runSelectionKey struct{ scan shared.ID }

// selectionTrace carries what a trigger resolved, or refused, out of it for
// the audit entry.
type selectionTrace struct{ record *RunSelection }

type selectionTraceKey struct{}

// auditSelectionRun adds to the entry of a run of a scan with a rule what R15
// records: the rule, who it was resolved as, and the numbers, without a name.
// A run refused before the rule was resolved has the rule and the owner only.
func (tr *selectionTrace) auditSelectionRun(ev AuditEvent, sc *scan.Scan, sent int) AuditEvent {
	if sc.AssetSelection == nil {
		return ev
	}
	owner := ""
	if sc.CreatedBy != nil {
		owner = sc.CreatedBy.String()
	}
	ev = ev.WithMetadata("asset_selection", selectionText(sc.AssetSelection)).
		WithMetadata("asset_selection_owner", owner).WithMetadata("targets_sent", sent)
	if r := tr.record; r != nil {
		ev = ev.WithMetadata("assets_matched", r.Matched).WithMetadata("assets_archived", r.Archived).
			WithMetadata("assets_withheld", r.Withheld).WithMetadata("assets_sha256", r.AssetsSHA)
	}
	return ev
}

func selectionOfRun(ctx context.Context, sc *scan.Scan) *runSelection {
	r, _ := ctx.Value(runSelectionKey{sc.ID}).(*runSelection)
	return r
}

// withSelection resolves the scan's rule for one run and keeps the result in
// the returned context, where the approval facts and resolveScanTargets find
// it. A scan without a rule returns ctx unchanged.
func (s *Service) withSelection(ctx context.Context, sc *scan.Scan) (context.Context, error) {
	r, err := s.resolveSelection(ctx, sc)
	if err != nil || r == nil {
		return ctx, err
	}
	if tr, ok := ctx.Value(selectionTraceKey{}).(*selectionTrace); ok {
		tr.record = &r.record
	}
	empty := len(r.members) == 0
	s.markSelection(ctx, sc, empty)
	if empty && len(sc.Targets) == 0 && !sc.HasAssetGroup() {
		return ctx, errSelectionNoMatch
	}
	return context.WithValue(ctx, runSelectionKey{sc.ID}, r), nil
}

// resolveSelection resolves the scan's rule as its owner (nil: no rule).
func (s *Service) resolveSelection(ctx context.Context, sc *scan.Scan) (*runSelection, error) {
	if sc.SettingUnreadable("asset_selection") {
		return nil, errSelectionUnreadable
	}
	if sc.AssetSelection == nil {
		return nil, nil
	}
	if s.selections == nil {
		return nil, errSelectionUnavailable
	}
	if sc.CreatedBy == nil || sc.CreatedBy.IsZero() {
		return nil, ErrScanHasNoOwner
	}
	if s.ownerActivity != nil {
		active, err := s.ownerActivity.IsActiveTenantMember(ctx, sc.TenantID, *sc.CreatedBy)
		if err != nil {
			return nil, fmt.Errorf("check scan owner, run refused: %w", err)
		}
		if !active {
			return nil, ErrScanOwnerInactive
		}
	}
	m, err := s.selections.ResolveAs(ctx, sc.TenantID, *sc.CreatedBy, sc.AssetSelection)
	if err != nil {
		return nil, fmt.Errorf("resolve the scan's selection: %w", err)
	}
	rule, err := sc.AssetSelection.JSON()
	if err != nil {
		return nil, err
	}
	r := &runSelection{members: make([]groupScanMember, 0, len(m.Assets)), record: RunSelection{
		Rule: string(rule), Digest: sc.AssetSelection.Digest(), OwnerID: sc.CreatedBy.String(), Matched: len(m.Assets), Archived: m.Archived}}
	ids := make([]string, 0, len(m.Assets))
	for _, a := range m.Assets {
		ids = append(ids, a.ID.String())
		r.members = append(r.members, groupScanMember{ID: a.ID, Name: a.Name,
			MatchValues: scope.AssetExclusionValues(a.Type, a.Name, a.Properties),
			Type:        asset.TypeRef{Type: asset.AssetType(a.Type), SubType: a.SubType}})
	}
	slices.Sort(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, "\n")))
	r.record.AssetsSHA = hex.EncodeToString(sum[:])
	return r, nil
}

// markSelection keeps "matched nothing since". It is information for people:
// a failed write is logged and never stops the run.
func (s *Service) markSelection(ctx context.Context, sc *scan.Scan, empty bool) {
	if s.selectionMarks == nil {
		return
	}
	if err := s.selectionMarks.SetSelectionEmpty(ctx, sc.TenantID, sc.ID, empty, time.Now().UTC()); err != nil {
		s.logger.Warn("record whether the scan's selection matched", "scan_id", sc.ID.String(), "error", logger.SanitizeError(err))
	}
}

// selectionForResolve is the run's rule for resolveScanTargets: what
// withSelection resolved, or, for a caller that did not (a preview), a
// resolution now. The matches outside the data scope of whoever asks are taken
// out here, before anything can name them.
func (s *Service) selectionForResolve(ctx context.Context, sc *scan.Scan) ([]groupScanMember, *RunSelection, error) {
	r := selectionOfRun(ctx, sc)
	if r == nil {
		var err error
		if r, err = s.resolveSelection(ctx, sc); err != nil || r == nil {
			return nil, nil, err
		}
	}
	record := r.record
	if len(r.members) == 0 {
		return nil, &record, nil
	}
	if s.actScope == nil {
		return nil, nil, ErrActScopeUnavailable
	}
	ids := make([]shared.ID, 0, len(r.members))
	for _, m := range r.members {
		ids = append(ids, m.ID)
	}
	d, err := s.actScope.Check(ctx, actscope.Input{TenantID: sc.TenantID, FallbackUser: sc.CreatedBy, AssetIDs: ids})
	if err != nil {
		return nil, nil, fmt.Errorf("act-scope check of the selection failed: %w", err)
	}
	kept := make([]groupScanMember, 0, len(r.members))
	for _, m := range r.members {
		if d.RefusedAssets[m.ID] {
			record.Withheld++
			continue
		}
		kept = append(kept, m)
	}
	if tr, ok := ctx.Value(selectionTraceKey{}).(*selectionTrace); ok {
		tr.record = &record
	}
	return kept, &record, nil
}

// selectionWarnings says what a run left out of its rule, in numbers only.
func selectionWarnings(r *RunSelection) []string {
	var out []string
	if r.Matched == 0 {
		out = append(out, "no asset matches the scan's selection now; only its other targets are scanned")
	}
	if r.Withheld > 0 {
		out = append(out, fmt.Sprintf("%d asset(s) of the selection were left out: they are outside the data scope of whoever started this run", r.Withheld))
	}
	return out
}
