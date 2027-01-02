package handler

// A finding as this connection may see it now
// (docs/specs/mcp-finding-details.md, "One place for all tools").
//
// Every tool that gives a connected application more of a finding than a list
// row goes through findingsAsSeen. All rules are inside: the right to read
// findings, the person's data scope and campaigns, the campaign's rule for AI,
// the organization's switch and the person's consent, what is taken out of the
// texts, the size, the count of reads and the audit note. A caller adds nothing
// to the answer and takes nothing away.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

const (
	// maxSeenFindings bounds one call.
	maxSeenFindings = 50
	// maxSeenBytes is the size of one finding when the caller names none.
	maxSeenBytes = 64 << 10
	// maxSetBytes is the size of all findings of one call. The rest of a result
	// is for what the tool adds.
	maxSetBytes = mcpMaxResultBytes * 3 / 4

	// Texts of the evidence that are named in more than one place.
	detailFieldAround   = "around"
	detailFieldCode     = "code"
	detailFieldFlow     = "flow"
	detailFieldOutput   = "output"
	detailFieldPackage  = "package"
	detailFieldRequest  = "request"
	detailFieldResponse = "response"
	detailFieldText     = "text"

	seenFull    = "full"
	seenLimited = "limited"
)

// findingAsk is what a caller wants of each finding.
type findingAsk struct {
	// Parts are names of findingdetails.Parts.
	Parts []string
	// MaxBytes is the largest JSON size of one Finding, 0 for maxSeenBytes. The
	// texts of the details give way; the facts of a finding always come.
	MaxBytes int
}

func (a findingAsk) split() (parts []findingdetails.Part, err error) {
	for _, name := range a.Parts {
		if !detailPart(name) {
			return nil, toolInputError{"unknown part " + name}
		}
	}
	for _, p := range findingdetails.Parts {
		if slices.Contains(a.Parts, string(p)) {
			parts = append(parts, p)
		}
	}
	return parts, nil
}

// detailPart: a name findingAsk.Parts may hold.
func detailPart(name string) bool {
	return slices.Contains(findingdetails.Parts, findingdetails.Part(name))
}

// findingSeen is one finding as the connection may see it.
type findingSeen struct {
	// Finding is for untrusted_data. It went through the result guard, and a
	// second pass changes nothing.
	Finding map[string]any
	// Details is seenFull when every part that was asked for came whole. A part
	// of which nothing is stored does not make it seenLimited.
	Details string
	// LeftOut names what did not come, or not whole, and why.
	LeftOut []findingdetails.LeftOut
	// Suspicious names the texts that give orders.
	Suspicious []string

	codeAccess *findingdetails.CodeAccess
	finding    *vulnerability.Finding
	refusal    string // why no detail of it can be had
	refused    error  // the campaign keeps the whole finding back
	wait       int    // seconds until details can be read again
}

// leftOutNames are the parts of LeftOut as a caller asks for them, each once.
func (s findingSeen) leftOutNames() []string {
	var out []string
	for _, l := range s.LeftOut {
		name := l.Part
		switch name {
		case partAdvice, partClosingNote:
			name = string(findingdetails.PartDescription)
		case detailFieldRequest, detailFieldResponse, detailFieldOutput, detailFieldPackage, detailFieldCode, detailFieldAround, detailFieldFlow,
			"secret_match", "secret_lines", "secret_rule":
			name = string(findingdetails.PartEvidence)
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// detailsHelp says who can change that no details come.
var detailsHelp = map[string]string{ //nolint:gochecknoglobals // fixed texts
	string(mcpoauthapp.DetailsOff):          "An owner or administrator of the organization can allow it in Settings, Outside AI apps (MCP), Policy.",
	string(mcpoauthapp.DetailsNotConsented): "The user can allow it: disconnect this application, connect it again and tick the line about details.",
	string(mcpoauthapp.DetailsUnverified):   "Only verified applications get details. An owner or administrator can register this one for the organization.",
	detailsReasonAPIKey:                     "API keys get no details. Connect an application and sign in instead.",
}

// meta is what get_finding says beside the finding.
func (s findingSeen) meta() map[string]any {
	out := map[string]any{aiCheckFindingID: s.finding.ID().String(), "details_available": s.refusal == ""}
	if s.refusal != "" {
		out["details_reason"] = s.refusal
		if help := detailsHelp[s.refusal]; help != "" {
			out["details_help"] = help
		}
	}
	if s.refusal == detailsReasonNotShared && s.finding.Source() == vulnerability.FindingSourcePentest {
		out["details_tool"] = mcpToolPentestFinding
	}
	if s.codeAccess != nil {
		out["code_access"] = s.codeAccess
	}
	if len(s.LeftOut) > 0 {
		out["left_out"] = s.LeftOut
	}
	if len(s.Suspicious) > 0 {
		out["suspicious"] = s.Suspicious
	}
	return out
}

// findingsAsSeen returns the findings the connection may see, by id. One that
// is not there cannot be opened by the person or does not exist; which of both
// is not told. A connection over the limit of reads still gets the finding,
// its parts left out with detailsReasonTooMany.
//
// later are the ids, in their order, whose findings do not fit in one answer
// any more (maxSetBytes): the tool says that more follow and asks for them in
// another call. They are neither counted nor in the audit note.
func (h *MCPHandler) findingsAsSeen(ctx context.Context, tenantID string, ids []shared.ID, ask findingAsk) (seen map[shared.ID]findingSeen, later []shared.ID, err error) {
	all, later, err := h.seeFindings(ctx, tenantID, ids, ask)
	if err != nil {
		return nil, nil, err
	}
	out := make(map[shared.ID]findingSeen, len(all))
	for id, s := range all {
		if s.refused == nil {
			out[id] = s
		}
	}
	return out, later, nil
}

// seeFindings is findingsAsSeen with the findings a campaign keeps back, which
// have nothing but refused.
func (h *MCPHandler) seeFindings(ctx context.Context, tenantID string, ids []shared.ID, ask findingAsk) (seen map[shared.ID]findingSeen, later []shared.ID, err error) {
	parts, err := ask.split()
	switch {
	case err != nil:
		return nil, nil, err
	case len(ids) > maxSeenFindings:
		return nil, nil, toolInputError{fmt.Sprintf("at most %d findings", maxSeenFindings)}
	case len(parts) > 0 && !middleware.IsDelegatedCredential(ctx):
		return nil, nil, toolInputError{"description, location, evidence, comments and history are for connected applications"}
	case !middleware.HasPermission(ctx, string(permission.FindingsRead)):
		return nil, nil, fmt.Errorf("%w: %s", shared.ErrForbidden, sayMissing(ctx, string(permission.FindingsRead)))
	}
	found, err := h.findings.GetFindingsWithScope(ctx, tenantID, ids, actingUser(ctx), callerIsAdmin(ctx))
	if err != nil {
		return nil, nil, err
	}
	out, open, err := h.chooseReadable(ctx, tenantID, ids, found, len(parts) > 0)
	if err != nil {
		return nil, nil, err
	}
	assets := h.assetsOf(ctx, tenantID, out)
	var details map[shared.ID]findingdetails.Details
	if len(open) > 0 {
		sources := sourcesOf(assets)
		if slices.Contains(parts, findingdetails.PartEvidence) {
			h.confirmSources(ctx, tenantID, open, sources)
		}
		if details, err = h.details.Read(ctx, open, parts, connectionOf(ctx), sources); err != nil {
			h.logger.Error("mcp: details of findings", "findings", len(open), "error", err)
			details = nil
		}
	}
	turns, err := h.turnsOf(ctx, tenantID, out)
	if err != nil {
		return nil, nil, err
	}
	people, err := h.peopleOf(ctx, tenantID, out)
	if err != nil {
		return nil, nil, err
	}
	limit := ask.MaxBytes
	if limit <= 0 || limit > maxSeenBytes {
		limit = maxSeenBytes
	}
	used := 0
	for _, id := range ids {
		s, ok := out[id]
		if !ok || s.refused != nil || s.Finding != nil {
			continue
		}
		if len(later) > 0 { // the order holds: nothing jumps ahead
			later = append(later, id)
			delete(out, id)
			continue
		}
		d, read := details[s.finding.ID()]
		if !read {
			d = nothingOf(parts, s)
		}
		facts := h.findingFacts(ctx, tenantID, s.finding, assets[s.finding.AssetID()])
		facts.Turn = string(turns[id])
		facts.setPeople(people[id], actingUser(ctx))
		var size int
		if s.Finding, d, size, err = fitFinding(facts, d, limit); err != nil {
			return nil, nil, err
		}
		if used += size; used > maxSetBytes && used > size {
			later = append(later, id)
			delete(out, id)
			continue
		}
		whole := details[s.finding.ID()]
		// Counted here, so that one that comes later is not counted twice.
		if s.refusal == "" && len(parts) > 0 {
			if s.wait = h.countDetails(ctx, id); s.wait > 0 {
				if s.Finding, d, _, err = fitFinding(facts, nothingOf(parts, s), limit); err != nil {
					return nil, nil, err
				}
			}
		}
		detailsNoteFrom(ctx).add(id, d)
		if s.refusal == "" && s.wait == 0 && slices.Contains(parts, findingdetails.PartEvidence) {
			if !read {
				whole = d
			}
			h.markEvidenceRead(ctx, tenantID, s.finding, whole, d)
		}
		// Of what goes out, so after fitFinding.
		s.LeftOut, s.Suspicious, s.codeAccess = d.LeftOut, d.Suspicious, d.CodeAccess()
		s.Details = seenFull
		if slices.ContainsFunc(s.LeftOut, func(l findingdetails.LeftOut) bool { return l.Reason != findingdetails.ReasonNone }) {
			s.Details = seenLimited
		}
		out[id] = s
	}
	return out, later, nil
}

// chooseReadable are the findings with why something is kept back, and those
// whose details may be read now, in the order of ids: the limit cuts at the end.
func (h *MCPHandler) chooseReadable(ctx context.Context, tenantID string, ids []shared.ID, found map[shared.ID]*vulnerability.Finding, details bool) (out map[shared.ID]findingSeen, open []*vulnerability.Finding, err error) {
	out = make(map[shared.ID]findingSeen, len(found))
	campaigns := map[shared.ID]error{}
	left := -1 // how many more may be read in this hour, once it is known
	for _, id := range ids {
		f := found[id]
		if _, done := out[id]; done || f == nil {
			continue
		}
		s := findingSeen{finding: f, refused: h.campaignRefusal(ctx, tenantID, f, campaigns)}
		if s.refused != nil && !keptBack(s.refused) {
			return nil, nil, s.refused
		}
		if s.refused == nil {
			s.refusal = h.detailsRefusal(ctx, f)
			if s.refusal == "" && details {
				if left < 0 {
					left = h.detailsLeft(ctx)
				}
				if len(open) < left {
					open = append(open, f)
				}
			}
		}
		out[id] = s
	}
	return out, open, nil
}

// nothingOf leaves all parts out: for the refusal, the limit, or because they
// could not be read, which does not mean that nothing is recorded.
func nothingOf(parts []findingdetails.Part, s findingSeen) findingdetails.Details {
	reason := detailsReasonUnavailable
	switch {
	case s.refusal != "":
		reason = s.refusal
	case s.wait > 0:
		reason = detailsReasonTooMany
	}
	d := findingdetails.Details{}
	for _, p := range parts {
		d.LeftOut = append(d.LeftOut, findingdetails.LeftOut{Part: string(p), Reason: findingdetails.Reason(reason)})
	}
	return d
}

// campaignRefusal is checkFindingAI, with one read for each campaign.
func (h *MCPHandler) campaignRefusal(ctx context.Context, tenantID string, f *vulnerability.Finding, known map[shared.ID]error) error {
	campaign := f.PentestCampaignID()
	if f.Source() != vulnerability.FindingSourcePentest || campaign == nil {
		return h.checkFindingAI(ctx, tenantID, f)
	}
	err, ok := known[*campaign]
	if !ok {
		err = h.checkFindingAI(ctx, tenantID, f)
		known[*campaign] = err
	}
	return err
}

// keptBack: err says that the person or the connection may not see the
// finding, not that something broke.
func keptBack(err error) bool {
	var restricted mcpRestrictedError
	//errmap:ok no answer is made of it: such a finding is left out like one that does not exist
	return errors.As(err, &restricted) || errors.Is(err, shared.ErrNotFound) || errors.Is(err, shared.ErrForbidden)
}

// assetsOf reads the assets of the findings at once; the rule of
// findingAssetName holds. Without them the names are missing, no more.
func (h *MCPHandler) assetsOf(ctx context.Context, tenantID string, seen map[shared.ID]findingSeen) map[shared.ID]*assetdom.Asset {
	var ids []shared.ID
	for _, s := range seen {
		if id := s.finding.AssetID(); s.refused == nil && !id.IsZero() && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if h.assets == nil || len(ids) == 0 {
		return nil
	}
	assets, err := h.assets.GetAssets(ctx, tenantID, ids)
	if err != nil {
		h.logger.Warn("mcp: assets of findings", "error", logger.SanitizeError(err))
		return nil
	}
	return assets
}

// sourcesOf is what the details need of the assets.
func sourcesOf(assets map[shared.ID]*assetdom.Asset) findingdetails.Sources {
	out := make(findingdetails.Sources, len(assets))
	for id, a := range assets {
		if a != nil {
			ref := assetdom.CanonicalPair(a.Type(), a.SubType())
			out[id] = findingdetails.Source{Repository: stage.IsRepositoryType(ref), Name: a.Name()}
		}
	}
	return out
}

// confirmSources marks the repositories of the findings that the organization
// confirmed and the person may see, all in one go. When that cannot be read they
// stay what they are without it: a claim of a report.
func (h *MCPHandler) confirmSources(ctx context.Context, tenantID string, open []*vulnerability.Finding, sources findingdetails.Sources) {
	names := map[shared.ID]string{}
	for _, f := range open {
		if s := sources[f.AssetID()]; s.Repository && findingdetails.InCode(f) {
			names[f.AssetID()] = s.Name
		}
	}
	tid, err := shared.IDFromString(tenantID)
	if h.repositories == nil || len(names) == 0 || err != nil {
		return
	}
	confirmed, err := h.repositories.Confirmed(ctx, tid, names)
	if err != nil {
		h.logger.Warn("mcp: confirmed repositories", "error", logger.SanitizeError(err))
		return
	}
	for id, r := range confirmed {
		s := sources[id]
		s.Confirmed = &r
		sources[id] = s
	}
}

// turnsOf says whose turn each finding is that is not kept back, in one read.
// When that fails there is no answer rather than one with a wrong turn.
func (h *MCPHandler) turnsOf(ctx context.Context, tenantID string, seen map[shared.ID]findingSeen) (map[shared.ID]vulnerability.FindingTurn, error) {
	var findings []*vulnerability.Finding
	for _, s := range seen {
		if s.refused == nil {
			findings = append(findings, s.finding)
		}
	}
	return h.findings.FindingTurns(ctx, tenantID, findings)
}

// peopleOf says who each finding that is not kept back names, in one read.
func (h *MCPHandler) peopleOf(ctx context.Context, tenantID string, seen map[shared.ID]findingSeen) (map[shared.ID]vulnerability.FindingPeople, error) {
	var findings []*vulnerability.Finding
	for _, s := range seen {
		if s.refused == nil {
			findings = append(findings, s.finding)
		}
	}
	return h.findings.FindingPeople(ctx, tenantID, findings)
}

func (h *MCPHandler) findingFacts(ctx context.Context, tenantID string, f *vulnerability.Finding, a *assetdom.Asset) mcpFindingDetail {
	name := ""
	if a != nil {
		name = a.Name()
	}
	whole := h.wholeAddresses(ctx, f)
	dto := mcpFindingDetail{mcpFindingDTO: toFindingDTO(f, name, whole),
		mcpFindingTarget: toFindingTarget(f, a, whole), mcpFindingFacts: toFindingFacts(f)}
	dto.NotSeenNote, dto.HeldNote = mcpFlagNotes(f)
	dto.ConsoleURL = h.findingURL(ctx, tenantID, dto.ID)
	dto.SLACorrection = h.slaCorrectionOf(ctx, f)
	return dto
}

// slaCorrectionOf reads the correction of a finding's deadline; f is one the
// caller has already been let see.
func (h *MCPHandler) slaCorrectionOf(ctx context.Context, f *vulnerability.Finding) *FindingSLACorrectionResponse {
	if h.work.SLAClock == nil || f.SLADeadline() == nil {
		return nil
	}
	c, err := h.work.SLAClock.SLAClock(ctx, f.TenantID(), f.ID())
	if err != nil {
		h.logger.Debug("mcp sla correction: clock read failed", "error", logger.SanitizeError(err))
		return nil
	}
	return slaCorrectionResponse(c, f)
}

// fitFinding puts facts and details together in at most limit bytes. All texts
// get the same largest length, so the short ones stay whole; each one that was
// shortened is named with ReasonCut. The history and then the place go last.
// size is how many bytes it takes.
func fitFinding(facts mcpFindingDetail, d findingdetails.Details, limit int) (out map[string]any, sent findingdetails.Details, size int, err error) {
	out, ok := guardUntrusted(facts).(map[string]any)
	if !ok {
		return nil, d, 0, errors.New("mcp: a finding that is no object")
	}
	base, err := json.Marshal(out)
	if err != nil {
		return nil, d, 0, err
	}
	if len(d.Sent()) == 0 {
		return out, d, len(base), nil
	}
	room := limit - len(base) - len(`,"details":`)
	d = eachText(d, func(_, s string) string { return strings.TrimRight(guardString(s, mcpMaxLongRunes), " ") })
	fits := func(d findingdetails.Details) bool {
		b, err := json.Marshal(d)
		return err == nil && len(b) <= room
	}
	if !fits(d) {
		d = shortenTo(d, fits)
	}
	if len(d.Sent()) > 0 {
		out["details"] = guardUntrusted(d)
	}
	whole, err := json.Marshal(out)
	return out, d, len(whole), err
}

// shortenTo gives every text of d the largest common length that fits.
func shortenTo(d findingdetails.Details, fits func(findingdetails.Details) bool) findingdetails.Details {
	longest := 0
	eachText(d, func(_, s string) string { longest = max(longest, utf8.RuneCountInString(s)); return s })
	runes := longest - sort.Search(longest, func(less int) bool { return fits(shortTexts(d, longest-less)) })
	out := shortTexts(d, runes)
	leave := func(name string) {
		if l := (findingdetails.LeftOut{Part: name, Reason: findingdetails.ReasonCut}); !slices.Contains(out.LeftOut, l) {
			out.LeftOut = append(out.LeftOut, l)
		}
	}
	eachText(d, func(name, s string) string {
		if utf8.RuneCountInString(s) > runes {
			leave(name)
		}
		return s
	})
	if !fits(out) && len(out.History) > 0 {
		out.History, out.HistoryTotal = nil, 0
		leave(string(findingdetails.PartHistory))
	}
	if !fits(out) && out.Location != nil {
		out.Location = nil
		leave(string(findingdetails.PartLocation))
	}
	return out
}

func shortTexts(d findingdetails.Details, runes int) findingdetails.Details {
	return eachText(d, func(_, s string) string {
		if runes == 0 {
			return ""
		}
		return safetext.Truncate(s, runes)
	})
}

// eachText returns a copy of d with every text but the place replaced.
func eachText(d findingdetails.Details, f func(name, s string) string) findingdetails.Details {
	d.LeftOut = slices.Clone(d.LeftOut)
	d.Description, d.Advice, d.ClosingNote = f("description", d.Description), f(partAdvice, d.Advice), f(partClosingNote, d.ClosingNote)
	if d.Evidence != nil {
		e := findingdetails.Texts{Request: f(detailFieldRequest, d.Evidence.Request), Response: f(detailFieldResponse, d.Evidence.Response),
			Output: f(detailFieldOutput, d.Evidence.Output), Package: f(detailFieldPackage, d.Evidence.Package), Code: f(detailFieldCode, d.Evidence.Code)}
		if d.Evidence.Around != nil {
			if a := (findingdetails.Around{FirstLine: d.Evidence.Around.FirstLine, Text: f(detailFieldAround, d.Evidence.Around.Text)}); a.Text != "" {
				e.Around = &a
			}
		}
		e.Flow = eachFlowText(d.Evidence.Flow, f)
		d.Evidence = &e
		if e == (findingdetails.Texts{}) {
			d.Evidence = nil
		}
	}
	if d.Secret != nil {
		s := *d.Secret
		s.Match, s.Lines = f("secret_match", s.Match), f("secret_lines", s.Lines)
		if s.Lines == "" {
			s.FirstLine = 0
		}
		d.Secret = &s
	}
	var comments []findingdetails.Comment
	for _, c := range d.Comments {
		if c.Content = f("comments", c.Content); c.Content != "" {
			comments = append(comments, c)
		}
	}
	d.Comments = comments
	return d
}

// eachFlowText is eachText for a data flow: a piece of code without text and a
// flow without anything left go.
func eachFlowText(flow *findingdetails.DataFlow, f func(name, s string) string) *findingdetails.DataFlow {
	if flow == nil {
		return nil
	}
	out := findingdetails.DataFlow{Steps: f(detailFieldFlow, flow.Steps), Notes: flow.Notes}
	for _, c := range flow.Code {
		if c.Text = f(detailFieldFlow, c.Text); c.Text != "" {
			out.Code = append(out.Code, c)
		}
	}
	if out.Steps == "" && len(out.Code) == 0 {
		return nil
	}
	return &out
}
