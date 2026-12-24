package handler

// Asset names in scans and scan runs (docs/architecture/scan-run-names.md). A
// scan and its runs are read under scans:read in the whole organization, but a
// person with a limited data scope is shown only the names the inventory shows
// them. Counts stay; what is left out is counted (names_hidden). One check
// answers for a whole page.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/actscope"
	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/assetselection"
	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// readerScope resolves the caller's data scope (*datascope.Enforcer).
type readerScope interface {
	Resolve(ctx context.Context, tenantID shared.ID) (*shared.DataScope, error)
}

// personScope resolves a person's own data scope (*datascope.Enforcer).
type personScope interface {
	ForUser(ctx context.Context, tenantID, userID shared.ID) (*shared.DataScope, error)
}

// AssetNameReader answers for names (*postgres.DataScopeRepository).
type AssetNameReader interface {
	// AssetNamesInScope returns those of names that are assets in the
	// user's data scope, in one query.
	AssetNamesInScope(ctx context.Context, tenantID, userID shared.ID, names []string) ([]string, error)
	// RunTargets returns the distinct targets of a run's tasks (of one task,
	// when task is set), at most limit.
	RunTargets(ctx context.Context, tenantID, runID shared.ID, task *shared.ID, limit int) ([]string, error)
	// GroupsInScope reports whether every asset of the groups is in the
	// user's data scope, in one query.
	GroupsInScope(ctx context.Context, tenantID, userID shared.ID, groups []string) (bool, error)
}

// maxTextTargets bounds the targets read to decide whether a run's free text
// opens; a larger run stays closed to a reader with a limited scope.
const maxTextTargets = 10000

// ReaderNames decides which target names a reader of scans and runs is shown.
// A nil *ReaderNames shows everything (handlers without the wiring).
type ReaderNames struct {
	scope readerScope
	names AssetNameReader
}

// NewReaderNames returns the filter.
func NewReaderNames(scope readerScope, names AssetNameReader) *ReaderNames {
	return &ReaderNames{scope: scope, names: names}
}

// limitedReader is a reader with a limited data scope.
type limitedReader struct {
	names          AssetNameReader
	tenant, person shared.ID
}

// limited returns the reader when their data scope is limited, else nil. An
// administrator costs no query; for anyone else the scope is resolved once
// per request.
func (n *ReaderNames) limited(ctx context.Context, tenant string) (*limitedReader, error) {
	if n == nil || n.scope == nil || middleware.IsAdmin(ctx) {
		return nil, nil
	}
	tid, err := shared.IDFromString(tenant)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	s, err := n.scope.Resolve(ctx, tid)
	if err != nil {
		return nil, fmt.Errorf("resolve the reader's data scope: %w", err)
	}
	if !s.Restricted() {
		return nil, nil
	}
	// An API key counts as the person it belongs to, as when it changes a
	// scan: a script of an administrator exports complete scans.
	if p, ok := n.scope.(personScope); ok && middleware.IsAPIKeyAuthenticated(ctx) && !s.UserID.IsZero() {
		if s, err = p.ForUser(ctx, tid, s.UserID); err != nil {
			return nil, fmt.Errorf("resolve the key owner's data scope: %w", err)
		}
		if !s.Restricted() {
			return nil, nil
		}
	}
	return &limitedReader{names: n.names, tenant: tid, person: s.UserID}, nil
}

// visible returns a predicate over names, from one query. A target that names
// an asset by its URL or host:port counts as that asset; anything that is not
// an asset in the reader's scope is not shown.
func (r *limitedReader) visible(ctx context.Context, names []string) (func(string) bool, error) {
	if len(names) == 0 || r.names == nil || r.person.IsZero() {
		return func(string) bool { return false }, nil
	}
	seen := make(map[string]bool, len(names))
	ask := make([]string, 0, len(names))
	for _, name := range names {
		for _, f := range actscope.MatchForms(name) {
			if !seen[f] {
				seen[f] = true
				ask = append(ask, f)
			}
		}
	}
	found, err := r.names.AssetNamesInScope(ctx, r.tenant, r.person, ask)
	if err != nil {
		return nil, fmt.Errorf("check asset names: %w", err)
	}
	in := make(map[string]bool, len(found))
	for _, f := range found {
		in[strings.ToLower(f)] = true
	}
	return func(name string) bool {
		for _, f := range actscope.MatchForms(name) {
			if in[strings.ToLower(f)] {
				return true
			}
		}
		return false
	}, nil
}

// textOpen reports whether the free text of a run, or of one task, may be
// shown: only when every target of it is in the reader's scope, because text
// cannot be filtered.
func (r *limitedReader) textOpen(ctx context.Context, run string, task *shared.ID) (bool, error) {
	runID, err := shared.IDFromString(run)
	if err != nil {
		return false, fmt.Errorf("%w: invalid run id", shared.ErrValidation)
	}
	if r.names == nil || r.person.IsZero() {
		return false, nil
	}
	targets, err := r.names.RunTargets(ctx, r.tenant, runID, task, maxTextTargets+1)
	if err != nil {
		return false, fmt.Errorf("read the run's targets: %w", err)
	}
	if len(targets) == 0 || len(targets) > maxTextTargets {
		return false, nil
	}
	visible, err := r.visible(ctx, targets)
	if err != nil {
		return false, err
	}
	for _, t := range targets {
		if !visible(t) {
			return false, nil
		}
	}
	return true, nil
}

// nameSlots is what may name targets: walk calls keep for every name and
// leaves out what keep refuses.
type nameSlots interface{ walkNames(keep func(string) bool) }

// filterNames shows the reader only names in their scope, with one query for
// all slots, and returns how many it left out of each.
func (r *limitedReader) filterNames(ctx context.Context, slots ...nameSlots) ([]int, error) {
	var all []string
	for _, s := range slots {
		s.walkNames(func(name string) bool { all = append(all, name); return true })
	}
	hidden := make([]int, len(slots)) // each name once, however often a slot has it
	if len(all) == 0 {
		return hidden, nil
	}
	visible, err := r.visible(ctx, all)
	if err != nil {
		return nil, err
	}
	for i, s := range slots {
		hidden[i] = dropNames(s, visible)
	}
	return hidden, nil
}

// dropNames leaves out of s every name keep refuses, and returns how many
// different names that were.
func dropNames(s nameSlots, keep func(string) bool) int {
	dropped := map[string]bool{}
	s.walkNames(func(name string) bool {
		if keep(name) {
			return true
		}
		dropped[strings.ToLower(name)] = true
		return false
	})
	return len(dropped)
}

// keepIf filters list in place by the name of each item.
func keepIf[T any](list []T, name func(*T) string, keep func(string) bool) []T {
	if len(list) == 0 {
		return list
	}
	out := list[:0]
	for i := range list {
		if keep(name(&list[i])) {
			out = append(out, list[i])
		}
	}
	return out
}

func asIs(s *string) string { return *s }

func (d *RunDispatchResponse) walkNames(keep func(string) bool) {
	if d == nil {
		return
	}
	d.Excluded = keepIf(d.Excluded, func(t *RunExcludedTarget) string { return t.Target }, keep)
	d.UncoveredTargets = keepIf(d.UncoveredTargets, func(t *RunUncoveredTarget) string { return t.Target }, keep)
	for i := range d.TargetExpansion {
		d.TargetExpansion[i].Sample = keepIf(d.TargetExpansion[i].Sample, asIs, keep)
	}
	d.TargetExpansion = keepIf(d.TargetExpansion, func(e *RunTargetExpansion) string { return e.Selector }, keep)
	for i := range d.Skipped {
		d.Skipped[i].Targets = keepIf(d.Skipped[i].Targets, asIs, keep)
	}
}

// runTaskNames are the names in a page of tasks.
type runTaskNames []RunTaskResponse

func (t runTaskNames) walkNames(keep func(string) bool) {
	for i := range t {
		t[i].SkippedTargets = keepIf(t[i].SkippedTargets, func(s *RunTaskSkippedTarget) string { return s.Target }, keep)
		t[i].CoverageGaps = keepIf(t[i].CoverageGaps, func(g *RunTaskCoverageGap) string { return g.Host }, keep)
	}
}

// ruleNames are the names in a scan's rule that chooses assets: the values of
// its name, domain and ip conditions (assetselection.HideValues). A condition
// loses its whole value and says so itself, so what a rule leaves out is not
// counted with the targets. Every answer that carries a rule passes it here,
// encoded or decoded.
type ruleNames struct {
	raw *json.RawMessage
	doc *map[string]any
	val *any
}

func (s ruleNames) walkNames(keep func(string) bool) {
	switch {
	case s.raw != nil:
		*s.raw = assetselection.HideValuesJSON(*s.raw, keep)
	case s.doc != nil && *s.doc != nil:
		*s.doc, _ = assetselection.HideValues(*s.doc, keep).(map[string]any)
	case s.val != nil && *s.val != nil:
		*s.val = assetselection.HideValues(*s.val, keep)
	}
}

// rule are the names in the rule the run used.
func (r *RunResponse) rule() ruleNames {
	if r.Selection == nil {
		return ruleNames{}
	}
	return ruleNames{raw: &r.Selection.Rule}
}

func nothing(string) bool { return false }

func (r *RunResponse) walkNames(keep func(string) bool) {
	r.Dispatch.walkNames(keep)
	if r.WindowWaits != nil {
		r.WindowWaits.Waiting = keepIf(r.WindowWaits.Waiting, func(w *scanapp.TargetWait) string { return w.Target }, keep)
	}
	runTaskNames(r.Tasks).walkNames(keep)
}

// dropText empties what a run says in free text.
func (r *RunResponse) dropText() {
	r.ErrorMessage, r.TextHidden = "", true
	if r.Dispatch != nil {
		r.Dispatch.Warnings = nil
	}
	for i := range r.StepRuns {
		r.StepRuns[i].ErrorMessage = ""
	}
	dropTaskText(r.Tasks)
}

func dropTaskText(tasks []RunTaskResponse) {
	for i := range tasks {
		tasks[i].ErrorMessage = ""
		for j := range tasks[i].SkippedTargets {
			tasks[i].SkippedTargets[j].Detail = ""
		}
		for j := range tasks[i].CoverageGaps {
			tasks[i].CoverageGaps[j].Detail = ""
		}
	}
}

// forRuns limits a page of runs: a list keeps the numbers and names nothing.
func (n *ReaderNames) forRuns(ctx context.Context, tenant string, runs ...*RunResponse) error {
	for _, run := range runs {
		run.hideOtherNames(ctx)
	}
	r, err := n.limited(ctx, tenant)
	if err != nil || r == nil {
		return err
	}
	for _, run := range runs {
		run.nameNothing()
	}
	return nil
}

// readsExclusions reports whether the reader may see the exclusions.
func readsExclusions(ctx context.Context) bool {
	return middleware.HasPermission(ctx, permission.ScopeRead.String())
}

// hideOtherNames leaves the general reason of the targets that an exclusion of
// another name of the asset, or of another site of the host, left out, for a
// reader who may not see exclusions.
// Targets the reader may not see are taken out as a whole (filterNames).
func (r *RunResponse) hideOtherNames(ctx context.Context) {
	if r == nil || r.Dispatch == nil || readsExclusions(ctx) {
		return
	}
	for i := range r.Dispatch.Excluded {
		rules := r.Dispatch.Excluded[i].Rules
		for j := range rules {
			if rules[j].OtherName != "" || rules[j].OtherSite {
				rules[j] = RunExclusionRule{Kind: rules[j].Kind, OtherName: rules[j].OtherName, OtherSite: rules[j].OtherSite}
			}
		}
	}
}

// hideOtherNames is the same for a preview. A target there can be one the
// reader typed: the names are only for a reader who may see the asset.
func (n *ReaderNames) hideOtherNames(ctx context.Context, tenant string, items []scanapp.ExcludedTarget) error {
	byOther := scopedom.RuleRef.HidesNames
	var targets []string
	for _, e := range items {
		if slices.ContainsFunc(e.Rules, byOther) {
			targets = append(targets, e.Target)
		}
	}
	if len(targets) == 0 {
		return nil
	}
	sees := func(string) bool { return false }
	if readsExclusions(ctx) {
		r, err := n.limited(ctx, tenant)
		if err != nil {
			return err
		}
		if r == nil {
			return nil
		}
		if sees, err = r.visible(ctx, targets); err != nil {
			return err
		}
	}
	for i := range items {
		if sees(items[i].Target) {
			continue
		}
		rules := slices.Clone(items[i].Rules)
		for j := range rules {
			if byOther(rules[j]) {
				rules[j] = rules[j].WithoutNames()
			}
		}
		items[i].Rules = rules
	}
	return nil
}

// nameNothing removes every target name and text.
func (r *RunResponse) nameNothing() {
	r.NamesHidden += dropNames(r, nothing)
	dropNames(r.rule(), nothing)
	r.dropText()
}

// forRun limits one run's page.
func (n *ReaderNames) forRun(ctx context.Context, tenant string, run *RunResponse) error {
	run.hideOtherNames(ctx)
	r, err := n.limited(ctx, tenant)
	if err != nil || r == nil {
		return err
	}
	hidden, err := r.filterNames(ctx, run, run.rule())
	if err != nil {
		return err
	}
	run.NamesHidden = hidden[0]
	open := false
	if run.NamesHidden == 0 {
		if open, err = r.textOpen(ctx, run.ID, nil); err != nil {
			return err
		}
	}
	if !open {
		run.dropText()
	}
	return nil
}

// forTasks limits a page of a run's tasks and returns how many names it left
// out.
func (n *ReaderNames) forTasks(ctx context.Context, tenant, run string, tasks []RunTaskResponse) (int, error) {
	r, err := n.limited(ctx, tenant)
	if err != nil || r == nil || len(tasks) == 0 {
		return 0, err
	}
	hidden, err := r.filterNames(ctx, runTaskNames(tasks))
	if err != nil {
		return 0, err
	}
	open := false
	if hidden[0] == 0 {
		if open, err = r.textOpen(ctx, run, nil); err != nil {
			return 0, err
		}
	}
	if !open {
		dropTaskText(tasks)
	}
	return hidden[0], nil
}

// scanNames are a scan's own targets.
type scanNames struct{ *ScanDetailResponse }

func (s scanNames) walkNames(keep func(string) bool) {
	s.Targets = keepIf(s.Targets, asIs, keep)
	s.SkippedTargets = keepIf(s.SkippedTargets, func(t *scan.SkippedTarget) string { return t.Target }, keep)
}

// forScans limits a page of scans. A person sees the targets of the scans they
// own: they typed them, or took the scan over.
func (n *ReaderNames) forScans(ctx context.Context, tenant string, scans ...*ScanDetailResponse) error {
	r, err := n.limited(ctx, tenant)
	if err != nil || r == nil {
		return err
	}
	slots := make([]nameSlots, 0, len(scans))
	others := make([]*ScanDetailResponse, 0, len(scans))
	for _, s := range scans {
		if s.LastRun != nil {
			s.LastRun.ErrorMessage = ""
		}
		if s.CreatedBy != nil && *s.CreatedBy == r.person.String() {
			continue
		}
		// A page shares no slice with the stored scan.
		s.Targets = append([]string(nil), s.Targets...)
		s.SkippedTargets = append([]scan.SkippedTarget(nil), s.SkippedTargets...)
		slots, others = append(slots, scanNames{s}), append(others, s)
	}
	for _, s := range others {
		slots = append(slots, ruleNames{raw: &s.AssetSelection})
	}
	hidden, err := r.filterNames(ctx, slots...)
	if err != nil {
		return err
	}
	for i, s := range others {
		s.TargetsHidden = hidden[i]
	}
	return nil
}

// nameNothing removes every target name.
func (s *ScanDetailResponse) nameNothing() {
	s.TargetsHidden = len(s.Targets) + len(s.SkippedTargets)
	s.Targets, s.SkippedTargets = nil, nil
	dropNames(ruleNames{raw: &s.AssetSelection}, nothing)
}

// errCloneNamesHidden refuses a copy that would show, to its new owner, what
// the scan does not show them.
var errCloneNamesHidden = shared.NewDomainError("SCAN_CLONE_NAMES_HIDDEN",
	"This scan has targets or a rule that names assets outside your data access, so you cannot clone it. Ask its owner, or create your own scan.",
	shared.ErrForbidden)

// admitClone refuses the clone of a scan with a name its reader is not shown:
// a clone belongs to whoever makes it, and owners see the names of their
// scans. Nothing is copied without them, that would be another scan.
func (n *ReaderNames) admitClone(ctx context.Context, tenant string) func(*scan.Scan) error {
	return func(sc *scan.Scan) error {
		filter, err := n.targetFilter(ctx, tenant)
		if err != nil || filter == nil {
			return err
		}
		names := scanapp.NamesOf(sc)
		keep, err := filter(sc.CreatedBy, names)
		if err != nil || keep == nil {
			return err
		}
		if slices.ContainsFunc(names, func(name string) bool { return !keep(name) }) {
			return errCloneNamesHidden
		}
		return nil
	}
}

// targetFilter returns which names of a scan of owner (scanapp.NamesOf) are
// shown, nil for all of them.
func (n *ReaderNames) targetFilter(ctx context.Context, tenant string) (func(owner *shared.ID, targets []string) (func(string) bool, error), error) {
	r, err := n.limited(ctx, tenant)
	if err != nil || r == nil {
		return nil, err
	}
	return func(owner *shared.ID, targets []string) (func(string) bool, error) {
		if owner != nil && owner.Equals(r.person) {
			return nil, nil
		}
		return r.visible(ctx, targets)
	}, nil
}

// previewNames are the names in a preview; the ones the reader typed are not
// news to them.
type previewNames struct {
	*scanapp.ZoneRoutingPreview
	typed map[string]bool
}

func (p previewNames) walkNames(keep func(string) bool) {
	also := func(name string) bool { return p.typed[strings.ToLower(strings.TrimSpace(name))] || keep(name) }
	p.Excluded = keepIf(p.Excluded, asIs, also)
	p.ExcludedDetail = keepIf(p.ExcludedDetail, func(t *scanapp.ExcludedTarget) string { return t.Target }, also)
	p.Targets = keepIf(p.Targets, func(t *scanapp.PreviewTarget) string { return t.Target }, also)
	for i := range p.Skipped {
		p.Skipped[i].Targets = keepIf(p.Skipped[i].Targets, asIs, also)
	}
	if p.Windows != nil {
		wait := func(w *scanapp.TargetWait) string { return w.Target }
		p.Windows.Waiting = keepIf(p.Windows.Waiting, wait, also)
		p.Windows.Never = keepIf(p.Windows.Never, wait, also)
	}
}

// forPreview limits the preview of a scan of asset groups. Without groups it
// names only what the reader typed and what their selectors match, which the
// preview already limits to their scope.
func (n *ReaderNames) forPreview(ctx context.Context, tenant string, typed, groups []string, p *scanapp.ZoneRoutingPreview) error {
	if p == nil {
		return nil
	}
	if err := n.hideOtherNames(ctx, tenant, p.ExcludedDetail); err != nil {
		return err
	}
	if len(groups) == 0 {
		return nil
	}
	r, err := n.limited(ctx, tenant)
	if err != nil || r == nil {
		return err
	}
	slots := previewNames{p, make(map[string]bool, len(typed))}
	for _, t := range typed {
		slots.typed[strings.ToLower(strings.TrimSpace(t))] = true
	}
	hidden, err := r.filterNames(ctx, slots)
	if err != nil {
		return err
	}
	p.NamesHidden = hidden[0]
	open := false
	if p.NamesHidden == 0 && !r.person.IsZero() {
		// The lists are samples: the texts can name members they leave out.
		if open, err = r.names.GroupsInScope(ctx, r.tenant, r.person, groups); err != nil {
			return fmt.Errorf("check the groups' assets: %w", err)
		}
	}
	if !open {
		p.TextHidden, p.Warnings = true, []string{}
		if p.Error != nil {
			p.Error.Message = codeText(p.Error.Code)
		}
	}
	return nil
}

// previewRefusal is err without the names of group members, for a reader with
// a limited scope.
func (n *ReaderNames) previewRefusal(ctx context.Context, tenant string, groups []string, err error) error {
	if len(groups) == 0 {
		return err
	}
	if r, lerr := n.limited(ctx, tenant); r != nil || lerr != nil {
		return withoutNames(err)
	}
	return err
}

// approvalNames are the targets of a scan's approval and of its changes.
type approvalNames struct {
	targets *[]string
	changes []scangov.Change
}

// The scan definition fields whose changes name targets.
const (
	changedTargets = "targets"
	changedRule    = "asset_selection"
)

// approvalRules are the rules that choose assets in an approval: in its
// definition, and before and after in its changes.
func approvalRules(def *scangov.Definition, changes []scangov.Change) []nameSlots {
	var out []nameSlots
	if def != nil {
		out = append(out, ruleNames{doc: &def.AssetSelection})
	}
	for i := range changes {
		if changes[i].Field == changedRule {
			// A change made here holds a map, one that was stored any JSON.
			out = append(out, ruleNames{val: &changes[i].Before}, ruleNames{val: &changes[i].After})
		}
	}
	return out
}

func (a approvalNames) walkNames(keep func(string) bool) {
	if a.targets != nil {
		*a.targets = keepIf(*a.targets, asIs, keep)
	}
	for i := range a.changes {
		if a.changes[i].Field == changedTargets {
			a.changes[i].Before = keepListed(a.changes[i].Before, keep)
			a.changes[i].After = keepListed(a.changes[i].After, keep)
		}
	}
}

// keepListed filters a change value that lists targets. Anything else is
// left out: it cannot be checked.
func keepListed(v any, keep func(string) bool) any {
	switch list := v.(type) {
	case nil:
		return nil
	case []string:
		return keepIf(slices.Clone(list), asIs, keep)
	case []any:
		return keepIf(slices.Clone(list), func(x *any) string { s, _ := (*x).(string); return s }, keep)
	}
	return nil
}

// forApprovals limits a page of approval requests, and of a scan's status,
// with one query.
func (n *ReaderNames) forApprovals(ctx context.Context, tenant string, status *ScanApprovalStatusResponse, requests ...*ScanApprovalRequestResponse) error {
	r, err := n.limited(ctx, tenant)
	if err != nil || r == nil {
		return err
	}
	slots, totals := make([]nameSlots, 0, len(requests)+1), make([]int, len(requests))
	for i, q := range requests {
		totals[i] = len(q.Definition.Targets)
		// A response shares no slice with the stored request.
		q.Definition.Targets, q.Changes = slices.Clone(q.Definition.Targets), slices.Clone(q.Changes)
		slots = append(slots, approvalNames{&q.Definition.Targets, q.Changes})
	}
	if status != nil {
		status.Changes = slices.Clone(status.Changes)
		slots = append(slots, approvalNames{nil, status.Changes})
	}
	for _, q := range requests {
		slots = append(slots, approvalRules(&q.Definition, q.Changes)...)
	}
	if status != nil {
		slots = append(slots, approvalRules(nil, status.Changes)...)
	}
	hidden, err := r.filterNames(ctx, slots...)
	if err != nil {
		return err
	}
	for i, q := range requests {
		if q.NamesHidden = hidden[i]; hidden[i] > 0 {
			q.TargetsTotal = totals[i]
		}
	}
	if status != nil {
		status.NamesHidden = hidden[len(requests)]
	}
	return nil
}

// targetlessCommands are the kinds of command that work on no target: their
// payload, result and error are about the sensor.
var targetlessCommands = map[string]bool{
	string(commanddom.CommandTypeHealthCheck):    true,
	string(commanddom.CommandTypeRefreshContent): true,
	string(commanddom.CommandTypeCancel):         true,
}

// commandNames are the targets a command's payload lists, the same ones
// RunTargets reads for a run's tasks.
type commandNames struct {
	fields map[string]json.RawMessage
	names  []string
	// unknown: the payload has targets that cannot be read.
	unknown bool
}

func namesOfCommand(payload json.RawMessage) *commandNames {
	c := &commandNames{}
	if len(payload) == 0 || bytes.Equal(payload, jsonNullLiteral) {
		return c
	}
	if json.Unmarshal(payload, &c.fields) != nil {
		c.unknown = true
		return c
	}
	var one string
	if raw, ok := c.fields["targets"]; ok && json.Unmarshal(raw, &c.names) != nil {
		c.names, c.unknown = nil, true
	}
	if raw, ok := c.fields["target"]; ok {
		if json.Unmarshal(raw, &one) != nil {
			c.unknown = true
		} else if one != "" {
			c.names = append(c.names, one)
		}
	}
	if len(c.names) > maxTextTargets {
		c.names, c.unknown = nil, true
	}
	return c
}

func (c *commandNames) walkNames(keep func(string) bool) { c.names = keepIf(c.names, asIs, keep) }

// open reports whether the command may be shown whole, once hidden of its
// targets were left out: every target is in the reader's scope, or the command
// works on none.
func (c *commandNames) open(kind string, hidden int) bool {
	return !c.unknown && hidden == 0 && (len(c.names) > 0 || targetlessCommands[kind])
}

// shownPayload is the payload for a reader with a limited scope: whole when
// the command is open, else the tool and the targets in sight. The run's
// context can name targets of other tasks; the run's page shows it.
func (c *commandNames) shownPayload(open bool) (json.RawMessage, error) {
	out := map[string]any{}
	if open {
		for k, v := range c.fields {
			if k != "context" {
				out[k] = v
			}
		}
	} else {
		for _, k := range []string{"scanner", mcpAuditTool, "capability"} {
			var s string
			if json.Unmarshal(c.fields[k], &s) == nil && s != "" {
				out[k] = s
			}
		}
		if len(c.names) > 0 {
			out["targets"] = c.names
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return json.Marshal(out)
}

// forCommands limits a page of commands, with one query. byFinding[i] says
// that command i is about a finding: the finding's own rule decided it.
func (n *ReaderNames) forCommands(ctx context.Context, tenant string, cmds []CommandResponse, byFinding []bool) error {
	r, err := n.limited(ctx, tenant)
	if err != nil || r == nil {
		return err
	}
	var (
		names  []*commandNames
		slots  []nameSlots
		limits []*CommandResponse
	)
	for i := range cmds {
		if !byFinding[i] {
			c := namesOfCommand(cmds[i].Payload)
			names, slots, limits = append(names, c), append(slots, c), append(limits, &cmds[i])
		}
	}
	hidden, err := r.filterNames(ctx, slots...)
	if err != nil {
		return err
	}
	for i, cmd := range limits {
		open := names[i].open(cmd.Type, hidden[i])
		if cmd.Payload, err = names[i].shownPayload(open); err != nil {
			return fmt.Errorf("limit a command's payload: %w", err)
		}
		if !open {
			cmd.NamesHidden, cmd.TextHidden = hidden[i], true
			cmd.Result, cmd.ErrorMessage = nil, ""
		}
	}
	return nil
}

// commandOpen reports whether the log of a command that is about no finding
// may be shown. get reads the command; only a limited reader needs it.
func (n *ReaderNames) commandOpen(ctx context.Context, tenant string, get func() (*commanddom.Command, error)) (bool, error) {
	r, err := n.limited(ctx, tenant)
	if err != nil || r == nil {
		return err == nil, err
	}
	cmd, err := get()
	if err != nil {
		return false, err
	}
	c := namesOfCommand(cmd.Payload)
	hidden, err := r.filterNames(ctx, c)
	if err != nil {
		return false, err
	}
	return c.open(string(cmd.Type), hidden[0]), nil
}

// guardedScan is a stored scan a reader with a limited scope changes or
// starts, when it belongs to someone else.
type guardedScan struct {
	*scan.Scan
	reader *limitedReader
}

// guardScan returns the scan when the caller has a limited scope and the scan
// is not theirs, else nil.
func (n *ReaderNames) guardScan(ctx context.Context, tenant, id string, get func(ctx context.Context, tenantID, scanID string) (*scan.Scan, error)) (*guardedScan, error) {
	r, err := n.limited(ctx, tenant)
	if err != nil || r == nil {
		return nil, err
	}
	sc, err := get(ctx, tenant, id)
	if err != nil {
		return nil, err
	}
	if sc.CreatedBy != nil && sc.CreatedBy.Equals(r.person) {
		return nil, nil
	}
	return &guardedScan{Scan: sc, reader: r}, nil
}

// keepHidden adds the targets of the scan the reader was not shown to the
// targets they sent, so saving a form never removes what the form left out.
func (g *guardedScan) keepHidden(ctx context.Context, sent []string) ([]string, error) {
	visible, err := g.reader.visible(ctx, g.Targets)
	if err != nil {
		return nil, err
	}
	out := append([]string(nil), sent...)
	for _, t := range g.Targets {
		if !visible(t) && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out, nil
}

// codeValidation is the domain code of a plain input error: it is about what
// the caller sent.
const codeValidation = "VALIDATION"

// withoutNames replaces the text of a refusal by the fixed text of its code: a
// refusal of a stored scan can name targets the reader is not shown.
func withoutNames(err error) error {
	code := ""
	var de *shared.DomainError
	switch {
	case scanWindowNeverOpens(err) != nil:
		code = scanapp.CodeWindowNeverOpens
	case errors.As(err, &de):
		code = de.Code
	}
	//errmap:ok a not-found names nothing and passes unchanged to the one error mapper
	if code == "" || code == codeValidation || errors.Is(err, shared.ErrNotFound) || errors.Is(err, errCloneNamesHidden) {
		return err
	}
	kind := shared.ErrValidation
	for _, k := range []error{shared.ErrConflict, shared.ErrForbidden} {
		if errors.Is(err, k) {
			kind = k
		}
	}
	return shared.NewDomainError(code, codeText(code), kind)
}

func codeText(code string) string {
	if spec, ok := apierror.Lookup(apierror.Code(code)); ok && spec.Message != "" {
		return spec.Message
	}
	return "The scan was refused. An administrator can see why"
}

// textWithoutNames is withoutNames for the text of an error ("CODE: message").
func textWithoutNames(text string) string {
	code, _, ok := strings.Cut(text, ": ")
	if !ok || code == codeValidation || strings.ToUpper(code) != code {
		return text
	}
	return code + ": " + codeText(code)
}
