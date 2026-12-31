// Package aievidence turns what a scanner recorded about a finding into text
// an AI model may read: the request and answer, the output of the tool, the
// package versions. Login data is taken out, what cannot be cleaned with
// certainty is left out, and a long text is cut around the place the check
// matched.
//
// Security model (docs/specs/ai-evidence.md):
//   - Nothing leaves unless the organization turned it on for exactly the
//     connection of this call, and the data class of the work allows it.
//   - Only the stored, already masked copy is read, never the secret store.
//     Removing login data does not depend on the masking policy: it also holds
//     for a model that gets real data and secret values.
//   - The text is untrusted. The caller puts it into a fence, and Suspicious
//     means that the result stays a suggestion.
//   - The rules of a pentest campaign are the caller's to check first.
package aievidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/aimask"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Reason says why a part is not there. It never holds a value.
type Reason string

const (
	// ReasonOff: the switch of the connection is off.
	ReasonOff Reason = "off"
	// ReasonClass: the data class of the work does not allow it.
	ReasonClass Reason = "class"
	// ReasonNone: nothing is stored.
	ReasonNone Reason = "none"
	// ReasonSecretFinding: a leaked secret sends no evidence.
	ReasonSecretFinding Reason = "secret_finding"
	// ReasonUnsafe: it could not be cleaned with certainty.
	ReasonUnsafe Reason = "unsafe"
	// ReasonLogin: the body of a sign-in, or of its answer, was removed.
	ReasonLogin Reason = "login"
	// ReasonMatchRemoved: the text the check matched was login data.
	ReasonMatchRemoved Reason = "match_removed"
	// ReasonTooLong: the request line alone is over the limit.
	ReasonTooLong Reason = "too_long"
	// ReasonOtherPage: the request is there, for another page than the finding's.
	ReasonOtherPage Reason = "other_page"
	// ReasonCut: only a part was sent, and nobody knows which place counts.
	ReasonCut Reason = "cut"
)

// Part is one text, cleaned and not yet masked.
type Part struct {
	Field aipolicy.Field
	Text  string
	// Cut: the text is a piece of what is stored. The matched part is in it, or
	// Missing says ReasonCut.
	Cut bool
}

// Missing names a field that is not there, or not whole.
type Missing struct {
	Field  aipolicy.Field
	Reason Reason
}

// Evidence is what may go to the model about one finding.
type Evidence struct {
	Parts   []Part
	Missing []Missing
	// Others is how many more requests and answers are stored.
	Others int
	// Recorded is how many pieces of evidence are stored; nil: not looked up.
	Recorded *int
	// Suspicious: a text gives orders or hides characters.
	Suspicious bool
	// GroupKey is the same for findings whose evidence differs only in the
	// asset's own names. "": never answer this finding together with another.
	// It says nothing about the check, the severity, the connection or the
	// organization; the caller adds them.
	GroupKey string
}

// Fields are the fields of this package, in the order they are sent.
var Fields = []aipolicy.Field{
	aipolicy.FieldFindingPackage, aipolicy.FieldFindingRequest, aipolicy.FieldFindingResponse, aipolicy.FieldFindingOutput,
}

// Store reads the stored records of an organization's findings. A finding
// that is not the organization's is not in the answer.
type Store interface {
	ForAI(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) (map[shared.ID]evidencedom.ForAI, error)
	// CountForAI is how many pieces are stored for one finding.
	CountForAI(ctx context.Context, tenantID, findingID shared.ID) (int, error)
}

// Policies reads the switch.
type Policies interface {
	GetMasking(ctx context.Context, tenantID shared.ID) (tenant.AIMaskingPolicy, error)
}

// Service builds the evidence of findings.
type Service struct {
	store    Store
	policies Policies
	// personal: see composer.
	personal bool
	// places says where the leaked secrets are. nil: no code goes.
	places codeview.Places
}

// SetSecretPlaces wires the look-up of where the leaked secrets are.
func (s *Service) SetSecretPlaces(p codeview.Places) { s.places = p }

// NewService builds the service.
func NewService(store Store, policies Policies) *Service {
	return &Service{store: store, policies: policies}
}

// MaxFindings bounds one ForFindings call.
const MaxFindings = 200

// Allowed says whether evidence goes to this connection now: "", ReasonOff or
// ReasonClass. An error means that nothing may be sent.
func (s *Service) Allowed(ctx context.Context, tenantID shared.ID, conn tenant.AIConnection, ceiling aipolicy.Class) (Reason, error) {
	policy, err := s.policies.GetMasking(ctx, tenantID)
	if err != nil {
		return ReasonOff, fmt.Errorf("evidence: read the switch: %w", err)
	}
	if !policy.SendsEvidence(conn) {
		return ReasonOff, nil
	}
	if !slices.ContainsFunc(Fields, func(f aipolicy.Field) bool { return aipolicy.Allowed(f, ceiling) }) {
		return ReasonClass, nil
	}
	return "", nil
}

// ForFinding is ForFindings for one finding. hosts are the asset's own names
// and addresses.
func (s *Service) ForFinding(ctx context.Context, f *vulnerability.Finding, conn tenant.AIConnection, ceiling aipolicy.Class, hosts []string) (Evidence, error) {
	if f == nil {
		return Evidence{}, fmt.Errorf("%w: no finding", shared.ErrValidation)
	}
	out, err := s.ForFindings(ctx, []*vulnerability.Finding{f}, conn, ceiling, func(*vulnerability.Finding) []string { return hosts })
	if err != nil {
		return Evidence{}, err
	}
	return out[f.ID()], nil
}

// CountRecorded is how many pieces of evidence are stored for the finding, whether
// or not they may be sent.
func (s *Service) CountRecorded(ctx context.Context, f *vulnerability.Finding) (int, error) {
	n, err := s.store.CountForAI(ctx, f.TenantID(), f.ID())
	if err != nil {
		return 0, fmt.Errorf("evidence: count the records: %w", err)
	}
	return n, nil
}

// ForFindings returns what may go to conn about findings of one organization,
// by finding id. The switch is read now. An error means that nothing may be
// sent.
func (s *Service) ForFindings(ctx context.Context, findings []*vulnerability.Finding, conn tenant.AIConnection, ceiling aipolicy.Class,
	hosts func(*vulnerability.Finding) []string) (map[shared.ID]Evidence, error) {
	tenantID, err := oneTenant(findings)
	if err != nil || len(findings) == 0 {
		return map[shared.ID]Evidence{}, err
	}
	reason, err := s.Allowed(ctx, tenantID, conn, ceiling)
	if err != nil {
		return nil, err
	}
	if reason != "" {
		out := make(map[shared.ID]Evidence, len(findings))
		for _, f := range findings {
			out[f.ID()] = nothing(reason)
		}
		return out, nil
	}
	return s.build(ctx, tenantID, findings, ceiling, hosts)
}

// Stored returns the same cleaned text for a person who reads an answer later,
// whatever the switch says now. The caller has checked that the person may
// open each finding. It must never be sent to a model.
func (s *Service) Stored(ctx context.Context, findings []*vulnerability.Finding, hosts func(*vulnerability.Finding) []string) (map[shared.ID]Evidence, error) {
	tenantID, err := oneTenant(findings)
	if err != nil || len(findings) == 0 {
		return map[shared.ID]Evidence{}, err
	}
	return s.build(ctx, tenantID, findings, aipolicy.ClassRestricted, hosts)
}

// ForOutside returns, by finding id, the cleaned text for an AI application
// that is no connection of the platform. Personal data is masked too, before a
// text is cut. The caller has checked, for this call,
// that the organization and the person allow it and that the person may read
// every finding.
func ForOutside(ctx context.Context, store Store, places codeview.Places, findings []*vulnerability.Finding) (map[shared.ID]Evidence, error) {
	tenantID, err := oneTenant(findings)
	if err != nil || len(findings) == 0 {
		return map[shared.ID]Evidence{}, err
	}
	return (&Service{store: store, places: places, personal: true}).build(ctx, tenantID, findings, aipolicy.ClassRestricted, nil)
}

func oneTenant(findings []*vulnerability.Finding) (shared.ID, error) {
	if len(findings) > MaxFindings {
		return shared.ID{}, fmt.Errorf("%w: at most %d findings", shared.ErrValidation, MaxFindings)
	}
	var id shared.ID
	for i, f := range findings {
		if f == nil || i > 0 && f.TenantID() != id {
			return shared.ID{}, fmt.Errorf("%w: findings of one organization", shared.ErrValidation)
		}
		id = f.TenantID()
	}
	return id, nil
}

func (s *Service) build(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding, ceiling aipolicy.Class,
	hosts func(*vulnerability.Finding) []string) (map[shared.ID]Evidence, error) {
	out := make(map[shared.ID]Evidence, len(findings))
	ids := make([]shared.ID, 0, len(findings))
	for _, f := range findings {
		if isSecret(f) {
			out[f.ID()] = nothing(ReasonSecretFinding)
			continue
		}
		ids = append(ids, f.ID())
	}
	if len(ids) == 0 {
		return out, nil
	}
	stored, err := s.store.ForAI(ctx, tenantID, ids)
	if err != nil {
		return nil, fmt.Errorf("evidence: read the records: %w", err)
	}
	var leaks codeview.Hidden
	if s.places != nil {
		if leaks, err = codeview.Load(ctx, s.places, findings, quotedFiles(findings, stored)...); err != nil {
			return nil, fmt.Errorf("evidence: check the code for leaked secrets: %w", err)
		}
	}
	for _, f := range findings {
		if isSecret(f) {
			continue
		}
		rec, ok := stored[f.ID()]
		if !ok {
			return nil, fmt.Errorf("evidence: %w", shared.ErrNotFound)
		}
		var names []string
		if hosts != nil {
			names = hosts(f)
		}
		out[f.ID()] = compose(f, rec, ceiling, names, s.personal, leaks)
	}
	return out, nil
}

// quotedFiles are the files the records quote code of.
func quotedFiles(findings []*vulnerability.Finding, stored map[shared.ID]evidencedom.ForAI) []codeview.File {
	var out []codeview.File
	for _, f := range findings {
		for _, r := range stored[f.ID()].Items {
			if r != nil && r.Item.File != nil {
				out = append(out, codeview.File{AssetID: f.AssetID(), Path: r.Item.File.Path})
			}
		}
	}
	return out
}

func nothing(reason Reason) Evidence {
	var e Evidence
	for _, f := range Fields {
		e.Missing = append(e.Missing, Missing{f, reason})
	}
	return e
}

func isSecret(f *vulnerability.Finding) bool {
	return f.FindingType() == vulnerability.FindingTypeSecret || f.Source() == vulnerability.FindingSourceSecret
}

// Mask returns the evidence with every part masked as its class asks. Call it
// with the run's masker before anything leaves.
func (e Evidence) Mask(m *aimask.Masker) Evidence {
	parts := make([]Part, len(e.Parts))
	for i, p := range e.Parts {
		p.Text = MaskPart(m, p.Field, p.Text)
		parts[i] = p
	}
	e.Parts = parts
	return e
}

// MaskPart masks one recorded text as its field asks.
func MaskPart(m *aimask.Masker, f aipolicy.Field, text string) string {
	switch {
	case f == aipolicy.FieldFindingPackage:
		return m.MaskPackage(text)
	case aipolicy.ClassOf(f) == aipolicy.ClassInternal:
		return m.MaskText(text)
	}
	return m.MaskStrict(text)
}

// whole reports that the field was sent and nothing of it is missing. A cut
// around the matched part is not missing; one without a known part is.
func (e Evidence) whole(f aipolicy.Field) bool {
	return slices.ContainsFunc(e.Parts, func(p Part) bool { return p.Field == f }) &&
		!slices.ContainsFunc(e.Missing, func(m Missing) bool { return m.Field == f })
}

// FalsePositivePossible reports whether what was sent can carry the verdict
// "likely false positive" for this kind of finding. snippetSent: the lines of
// code went with it. missing names what would be needed.
func (e Evidence) FalsePositivePossible(f *vulnerability.Finding, snippetSent bool) (ok bool, missing []aipolicy.Field) {
	if f == nil || isSecret(f) {
		return false, nil
	}
	const (
		pkg  = aipolicy.FieldFindingPackage
		req  = aipolicy.FieldFindingRequest
		resp = aipolicy.FieldFindingResponse
		out  = aipolicy.FieldFindingOutput
		code = aipolicy.FieldFindingSnippet
	)
	exchange := []aipolicy.Field{req, resp}
	// Each entry is one sufficient set of fields.
	var enough [][]aipolicy.Field
	switch f.Source() {
	case vulnerability.FindingSourcePentest, vulnerability.FindingSourceRedTeam, vulnerability.FindingSourceBugBounty:
		return false, nil
	case vulnerability.FindingSourceDAST:
		enough = [][]aipolicy.Field{exchange}
	case vulnerability.FindingSourceEASM:
		enough = [][]aipolicy.Field{exchange, {out}}
	case vulnerability.FindingSourceVA:
		enough = [][]aipolicy.Field{{out}, {pkg}}
	case vulnerability.FindingSourceSAST, vulnerability.FindingSourceSARIF:
		enough = [][]aipolicy.Field{{code}}
	case vulnerability.FindingSourceIaC:
		enough = [][]aipolicy.Field{{code}, {out}}
	case vulnerability.FindingSourceCSPM:
		enough = [][]aipolicy.Field{{out}}
	case vulnerability.FindingSourceSCA, vulnerability.FindingSourceSCATool, vulnerability.FindingSourceContainer:
		enough = [][]aipolicy.Field{{pkg}}
		if f.FindingType() == vulnerability.FindingTypeMisconfiguration {
			enough = [][]aipolicy.Field{{code}, {out}}
		}
	default:
		enough = [][]aipolicy.Field{exchange, {out}, {code}, {pkg}}
	}
	for i, set := range enough {
		var lacks []aipolicy.Field
		for _, field := range set {
			if field == code && !snippetSent || field != code && !e.whole(field) {
				lacks = append(lacks, field)
			}
		}
		if len(lacks) == 0 {
			return !e.Suspicious, nil
		}
		if i == 0 {
			missing = lacks
		}
	}
	return false, missing
}

// groupKey hashes the texts before they were cut.
func groupKey(texts []Part, hosts []string) string {
	type entry struct {
		Field aipolicy.Field
		Text  string
	}
	entries := make([]entry, 0, len(texts))
	for _, p := range texts {
		entries = append(entries, entry{p.Field, withoutHosts(p.Text, hosts)})
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
