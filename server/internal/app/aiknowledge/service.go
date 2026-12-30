// Package aiknowledge manages the knowledge an organization gives its AI
// agents and retrieves it for a run: sources with a visibility and a data
// class, document versions that a second person approves before any AI agent
// can retrieve them, secret refusal and prompt-injection quarantine at
// ingest, lexical retrieval scoped by the AI agent's own principal, and the
// record of what each run saw.
// Design: docs/architecture/ai-knowledge.md.
package aiknowledge

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/crypto"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	kdom "github.com/openctemio/openctem/server/pkg/domain/aiknowledge"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Quotas per organization.
const (
	MaxSources   = 50
	MaxDocuments = 2000
	MaxBytes     = 50 * 1024 * 1024
	// MaxTeams bounds the teams of one source.
	MaxTeams = 50
	// RunExcerpts is how many excerpts a single-shot run receives.
	RunExcerpts = 5
)

// Errors with their own API codes.
var (
	ErrQuota          = fmt.Errorf("%w: knowledge quota reached", shared.ErrValidation)
	ErrTooLarge       = fmt.Errorf("%w: document too large", shared.ErrValidation)
	ErrEmptyDocument  = fmt.Errorf("%w: document is empty", shared.ErrValidation)
	ErrHoldsSecret    = fmt.Errorf("%w: document holds a credential", shared.ErrValidation)
	ErrSelfApproval   = fmt.Errorf("%w: a second person must approve this knowledge", shared.ErrForbidden)
	ErrQuarantineAck  = fmt.Errorf("%w: quarantined text needs an explicit acknowledgement", shared.ErrConflict)
	ErrSourceInactive = fmt.Errorf("%w: the knowledge source is rejected or disabled", shared.ErrConflict)
)

// AgentLookup reads an AI agent of the organization.
type AIAgentLookup interface {
	Get(ctx context.Context, tenantID, id shared.ID) (*aidom.AIAgent, error)
}

// Service manages knowledge sources and retrieves knowledge.
type Service struct {
	repo     kdom.Repository
	aiAgents AIAgentLookup
	second   SecondApproverPolicy
	audit    *auditapp.AuditService
	enc      crypto.Encryptor
	logger   *logger.Logger
}

// New wires the service. agents may be nil (preview search refused).
func New(repo kdom.Repository, aiAgents AIAgentLookup, audit *auditapp.AuditService, log *logger.Logger) *Service {
	return &Service{repo: repo, aiAgents: aiAgents, audit: audit, enc: crypto.OrRefuse(nil),
		logger: log.With("service", "ai_knowledge")}
}

// SecondApproverPolicy says whether the organization asks a second person
// to approve high-risk automations and AI knowledge
// (tenantdom.SecuritySettings.HighRiskSecondApprover, off by default; owner
// decision 2026-12-17, research note 549 OD-7).
type SecondApproverPolicy interface {
	HighRiskSecondApprover(ctx context.Context, tenantID shared.ID) bool
}

// SetSecondApproverPolicy wires the organization's switch. Without it a
// second person approves, as before the switch (fail closed).
func (s *Service) SetSecondApproverPolicy(p SecondApproverPolicy) { s.second = p }

// secondPersonRequired reports whether knowledge its author approves needs
// another person in the organization.
func (s *Service) secondPersonRequired(ctx context.Context, tenantID shared.ID) bool {
	return s.second == nil || s.second.HighRiskSecondApprover(ctx, tenantID)
}

func (s *Service) log(ctx context.Context, actx auditapp.AuditContext, action audit.Action, id shared.ID, name, msg string, meta map[string]any) {
	if s.audit == nil {
		return
	}
	ev := auditapp.NewSuccessEvent(action, audit.ResourceTypeAIKnowledge, id.String()).WithResourceName(name).WithMessage(msg)
	for k, v := range meta {
		ev = ev.WithMetadata(k, v)
	}
	if err := s.audit.LogEvent(ctx, actx, ev); err != nil {
		s.logger.Error("failed to log audit event", "action", string(action), "error", err)
	}
}

// Actor is the person making a change.
type Actor struct {
	TenantID shared.ID
	UserID   shared.ID
	// Owner: the organization owner may approve their own content with a
	// recent sign-in (recorded as a self-approval).
	Owner bool
}

func (a Actor) valid() error {
	if a.TenantID.IsZero() || a.UserID.IsZero() {
		return fmt.Errorf("%w: a person must make this change", shared.ErrValidation)
	}
	return nil
}

// CreateSourceInput is a new source.
type CreateSourceInput struct {
	Name        string
	Description string
	Visibility  kdom.Visibility
	Class       kdom.Class
	TeamIDs     []shared.ID
}

func cleanName(name string) (string, error) {
	name = strings.TrimSpace(kdom.Normalize(name))
	if name == "" || utf8.RuneCountInString(name) > 120 || strings.ContainsRune(name, '\n') {
		return "", fmt.Errorf("%w: name must be 1 to 120 characters on one line", shared.ErrValidation)
	}
	return name, nil
}

func cleanDescription(d string) (string, error) {
	d = kdom.Normalize(d)
	if utf8.RuneCountInString(d) > 1000 {
		return "", fmt.Errorf("%w: description is longer than 1000 characters", shared.ErrValidation)
	}
	return d, nil
}

// CreateSource stores a pending source.
func (s *Service) CreateSource(ctx context.Context, a Actor, in CreateSourceInput, actx auditapp.AuditContext) (*kdom.Source, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	name, err := cleanName(in.Name)
	if err != nil {
		return nil, err
	}
	desc, err := cleanDescription(in.Description)
	if err != nil {
		return nil, err
	}
	if !in.Visibility.Valid() || !in.Class.Valid() {
		return nil, fmt.Errorf("%w: visibility or data class", shared.ErrValidation)
	}
	teams := dedupeIDs(in.TeamIDs)
	switch {
	case in.Visibility == kdom.VisibilityTeams && len(teams) == 0:
		return nil, fmt.Errorf("%w: a team source needs at least one team", shared.ErrValidation)
	case in.Visibility == kdom.VisibilityOrganization && len(teams) > 0:
		return nil, fmt.Errorf("%w: an organization source has no teams", shared.ErrValidation)
	case len(teams) > MaxTeams:
		return nil, fmt.Errorf("%w: at most %d teams", shared.ErrValidation, MaxTeams)
	}
	u, err := s.repo.Usage(ctx, a.TenantID)
	if err != nil {
		return nil, err
	}
	if u.Sources >= MaxSources {
		return nil, ErrQuota
	}
	by := a.UserID
	src := &kdom.Source{ID: shared.NewID(), TenantID: a.TenantID, Name: name, Description: desc, Origin: kdom.OriginUpload,
		Visibility: in.Visibility, Class: in.Class, Status: kdom.SourcePending, TeamIDs: teams, CreatedBy: &by}
	if err := s.repo.CreateSource(ctx, src); err != nil {
		return nil, err
	}
	s.log(ctx, actx, audit.ActionAIKnowledgeSourceCreated, src.ID, src.Name, "Knowledge source created",
		map[string]any{"visibility": string(src.Visibility), "data_class": string(src.Class), "teams": len(teams)})
	return s.repo.GetSource(ctx, a.TenantID, src.ID)
}

func dedupeIDs(in []shared.ID) []shared.ID {
	seen := map[shared.ID]bool{}
	out := make([]shared.ID, 0, len(in))
	for _, id := range in {
		if !id.IsZero() && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// UpdateSource changes a source's name and description. Visibility, class
// and teams are fixed at creation: widening who may retrieve text would
// otherwise skip the approval.
func (s *Service) UpdateSource(ctx context.Context, a Actor, id shared.ID, name, description string, actx auditapp.AuditContext) (*kdom.Source, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	n, err := cleanName(name)
	if err != nil {
		return nil, err
	}
	d, err := cleanDescription(description)
	if err != nil {
		return nil, err
	}
	if err := s.repo.UpdateSourceText(ctx, a.TenantID, id, n, d); err != nil {
		return nil, err
	}
	s.log(ctx, actx, audit.ActionAIKnowledgeSourceUpdated, id, n, "Knowledge source renamed or described", nil)
	return s.repo.GetSource(ctx, a.TenantID, id)
}

// GetSource reads a source with its documents. Without Manage it is not found
// unless it is approved and open to the person, and only documents in use are named.
func (s *Service) GetSource(ctx context.Context, v Viewer, id shared.ID) (*kdom.Source, []*kdom.Document, error) {
	if err := v.valid(); err != nil {
		return nil, nil, err
	}
	src, err := s.repo.GetSource(ctx, v.TenantID, id)
	if err != nil {
		return nil, nil, err
	}
	if !v.Manage {
		f, err := s.folders(ctx, v.Actor)
		if err != nil {
			return nil, nil, err
		}
		if !f.readable(v.Actor, id) {
			return nil, nil, kdom.ErrSourceNotFound
		}
	}
	docs, err := s.repo.ListDocuments(ctx, v.TenantID, id)
	if err != nil {
		return nil, nil, err
	}
	if !v.Manage {
		docs = slices.DeleteFunc(docs, func(d *kdom.Document) bool { return d.Status != kdom.DocumentApproved })
		src = src.ForReaders(docs)
	}
	return src, docs, nil
}

// ListSources lists the organization's sources; without Manage, those approved and
// open to the person, with nothing said about texts not in use.
func (s *Service) ListSources(ctx context.Context, v Viewer) ([]*kdom.Source, error) {
	if err := v.valid(); err != nil {
		return nil, err
	}
	if v.Manage {
		return s.repo.ListSources(ctx, v.TenantID)
	}
	f, err := s.folders(ctx, v.Actor)
	if err != nil {
		return nil, err
	}
	docs, err := s.repo.ListFileVersions(ctx, v.TenantID)
	if err != nil {
		return nil, err
	}
	inUse := map[shared.ID][]*kdom.Document{}
	for _, d := range docs {
		if d.Status == kdom.DocumentApproved {
			inUse[d.SourceID] = append(inUse[d.SourceID], d)
		}
	}
	out := make([]*kdom.Source, 0, len(f.list))
	for _, src := range f.list {
		if f.readable(v.Actor, src.ID) {
			out = append(out, src.ForReaders(inUse[src.ID]))
		}
	}
	return out, nil
}

// AddDocumentInput is a document version. Replaces names any version of an
// existing document of the same source: the new text becomes its next
// version, pending until approved, while the approved version keeps serving.
type AddDocumentInput struct {
	Title    string
	Text     string
	Replaces *shared.ID
}

// SecretError names where a refused document holds a credential.
type SecretError struct {
	Line int
	Kind string
}

func (e *SecretError) Error() string { return ErrHoldsSecret.Error() }

// Unwrap lets errors.Is match ErrHoldsSecret.
func (e *SecretError) Unwrap() error { return ErrHoldsSecret }

// AddDocument ingests a document version: normalize, refuse credentials,
// split, flag prompt injection, store pending.
func (s *Service) AddDocument(ctx context.Context, a Actor, sourceID shared.ID, in AddDocumentInput, actx auditapp.AuditContext) (*kdom.Document, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	nd, err := prepareVersion(in.Title, in.Text)
	if err != nil {
		return nil, err
	}
	doc := nd.Document
	src, err := s.repo.GetSource(ctx, a.TenantID, sourceID)
	if err != nil {
		return nil, err
	}
	if src.Status == kdom.SourceRejected || src.Status == kdom.SourceDisabled {
		return nil, ErrSourceInactive
	}
	var lineage shared.ID
	if in.Replaces != nil {
		prev, err := s.repo.GetDocument(ctx, a.TenantID, *in.Replaces)
		if err != nil || prev.SourceID != sourceID {
			return nil, kdom.ErrDocumentNotFound
		}
		lineage = prev.LineageID
	}
	u, err := s.repo.Usage(ctx, a.TenantID)
	if err != nil {
		return nil, err
	}
	if (in.Replaces == nil && u.Documents >= MaxDocuments) || u.Bytes+int64(doc.Bytes) > MaxBytes {
		return nil, ErrQuota
	}
	by := a.UserID
	doc.TenantID, doc.SourceID, doc.LineageID, doc.CreatedBy = a.TenantID, sourceID, lineage, &by
	if err := s.repo.AddDocument(ctx, nd); err != nil {
		return nil, err
	}
	s.log(ctx, actx, audit.ActionAIKnowledgeDocumentAdded, sourceID, src.Name, "Knowledge document added for approval",
		versionMeta(doc))
	return doc, nil
}

// injected reports text that matches a known prompt-injection pattern or
// hides text (the cleaner the prompt builder uses).
func injected(title string, chunks []kdom.Chunk) bool {
	hit := func(v string) bool { return aiprompt.Clean(v).Suspicious }
	if hit(title) {
		return true
	}
	for _, c := range chunks {
		if hit(c.Title) || hit(c.Body) {
			return true
		}
	}
	return false
}

// Approve lets AI agents read a source's approved texts, for a new source or
// one that was off. It approves no text: each waiting version is approved on
// its own, by the digest of what was read (ApproveFile). When the organization
// asks a second person, the author of a new source cannot approve it unless
// they are the organization owner; an author's own approval is recorded as one.
func (s *Service) Approve(ctx context.Context, a Actor, id shared.ID, actx auditapp.AuditContext) (*kdom.Source, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	src, err := s.repo.GetSource(ctx, a.TenantID, id)
	if err != nil {
		return nil, err
	}
	if src.Status == kdom.SourceApproved {
		return nil, kdom.ErrNotPending
	}
	self := src.Status == kdom.SourcePending && src.CreatedBy != nil && *src.CreatedBy == a.UserID
	if self && !s.allowSelf(ctx, a) {
		return nil, ErrSelfApproval
	}
	from := []kdom.SourceStatus{kdom.SourcePending, kdom.SourceDisabled}
	if err := s.repo.Decide(ctx, a.TenantID, id, from, kdom.SourceApproved, a.UserID, self, ""); err != nil {
		return nil, err
	}
	s.log(ctx, actx, audit.ActionAIKnowledgeSourceApproved, id, src.Name, "Knowledge source approved for AI agents",
		map[string]any{"self_approved": self, "waiting": src.PendingDocuments})
	return s.repo.GetSource(ctx, a.TenantID, id)
}

func cleanReason(reason string) (string, error) {
	reason = strings.TrimSpace(kdom.Normalize(reason))
	if utf8.RuneCountInString(reason) > 500 {
		return "", fmt.Errorf("%w: reason is longer than 500 characters", shared.ErrValidation)
	}
	return reason, nil
}

// Reject rejects a pending source, or the pending versions of an approved
// one (the source keeps serving its approved versions).
func (s *Service) Reject(ctx context.Context, a Actor, id shared.ID, reason string, actx auditapp.AuditContext) (*kdom.Source, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	reason, err := cleanReason(reason)
	if err != nil {
		return nil, err
	}
	src, err := s.repo.GetSource(ctx, a.TenantID, id)
	if err != nil {
		return nil, err
	}
	to := kdom.SourceRejected
	if src.Status == kdom.SourceApproved {
		if src.PendingDocuments == 0 {
			return nil, kdom.ErrNotPending
		}
		to = kdom.SourceApproved
		err = s.repo.RejectPending(ctx, a.TenantID, id, a.UserID, reason)
	} else {
		err = s.repo.Decide(ctx, a.TenantID, id, []kdom.SourceStatus{kdom.SourcePending}, to, a.UserID, false, reason)
	}
	if err != nil {
		return nil, err
	}
	s.log(ctx, actx, audit.ActionAIKnowledgeSourceRejected, id, src.Name, "Knowledge rejected",
		map[string]any{"source_status": string(to)})
	return s.repo.GetSource(ctx, a.TenantID, id)
}

// Disable stops every AI agent from retrieving a source at once (tightening
// needs no second person).
func (s *Service) Disable(ctx context.Context, a Actor, id shared.ID, actx auditapp.AuditContext) (*kdom.Source, error) {
	if err := a.valid(); err != nil {
		return nil, err
	}
	src, err := s.repo.GetSource(ctx, a.TenantID, id)
	if err != nil {
		return nil, err
	}
	if err := s.repo.Decide(ctx, a.TenantID, id, []kdom.SourceStatus{kdom.SourceApproved, kdom.SourcePending},
		kdom.SourceDisabled, a.UserID, false, ""); err != nil {
		return nil, err
	}
	s.log(ctx, actx, audit.ActionAIKnowledgeSourceDisabled, id, src.Name, "Knowledge source disabled", nil)
	return s.repo.GetSource(ctx, a.TenantID, id)
}

// DeleteSource deletes a source with every document and draft. A draft in it
// that the person may not open refuses the deletion.
func (s *Service) DeleteSource(ctx context.Context, a Actor, id shared.ID, actx auditapp.AuditContext) error {
	if err := a.valid(); err != nil {
		return err
	}
	src, err := s.repo.GetSource(ctx, a.TenantID, id)
	if err != nil {
		return err
	}
	drafts, err := s.openDrafts(ctx, a, id)
	if err != nil {
		return err
	}
	if err := s.repo.DeleteSource(ctx, a.TenantID, id, drafts); err != nil {
		return err
	}
	s.log(ctx, actx, audit.ActionAIKnowledgeSourceDeleted, id, src.Name, "Knowledge source deleted", nil)
	return nil
}

// DeleteDocument deletes every version of a document, named by any of them.
func (s *Service) DeleteDocument(ctx context.Context, a Actor, id shared.ID, actx auditapp.AuditContext) error {
	if err := a.valid(); err != nil {
		return err
	}
	d, err := s.repo.GetDocument(ctx, a.TenantID, id)
	if err != nil {
		return err
	}
	return s.DeleteFile(ctx, a, d.LineageID, actx)
}

// MaxClassFor maps an AI agent's data class ceiling to the highest
// knowledge class it may receive; false: none (public ceiling, or a class
// that never leaves the organization).
func MaxClassFor(ceiling aidom.DataClass) (kdom.Class, bool) {
	switch ceiling {
	case aidom.DataClassInternal:
		return kdom.ClassInternal, true
	case aidom.DataClassRestricted:
		return kdom.ClassRestricted, true
	}
	return "", false
}

// Retrieve returns what an AI agent may retrieve for a query. The tenant and
// the agent are the run's; nothing in the query can widen them.
func (s *Service) Retrieve(ctx context.Context, tenantID shared.ID, aiAgent *aidom.AIAgent, query string, limit int) ([]kdom.Hit, error) {
	if aiAgent == nil || aiAgent.TenantID != tenantID {
		return nil, fmt.Errorf("%w: AI agent", shared.ErrNotFound)
	}
	maxClass, ok := MaxClassFor(aiAgent.DataClassCeiling)
	if !ok || len(kdom.Terms(query)) == 0 {
		return nil, nil
	}
	return s.repo.Search(ctx, kdom.Retriever{TenantID: tenantID, AIAgentID: aiAgent.ID, MaxClass: maxClass}, query, limit)
}

// Preview shows a person what one of the organization's AI agents would
// retrieve for a query.
func (s *Service) Preview(ctx context.Context, tenantID, aiAgentID shared.ID, query string) ([]kdom.Hit, error) {
	aiAgent, err := s.previewAIAgent(ctx, tenantID, aiAgentID)
	if err != nil {
		return nil, err
	}
	return s.Retrieve(ctx, tenantID, aiAgent, query, 8)
}

func (s *Service) previewAIAgent(ctx context.Context, tenantID, id shared.ID) (*aidom.AIAgent, error) {
	if s.aiAgents == nil {
		return nil, fmt.Errorf("%w: AI agent", shared.ErrNotFound)
	}
	aiAgent, err := s.aiAgents.Get(ctx, tenantID, id)
	if errors.Is(err, shared.ErrNotFound) {
		return nil, fmt.Errorf("%w: AI agent", shared.ErrNotFound)
	}
	return aiAgent, err
}

// MaxPersonQuery bounds a person's search, in characters.
const MaxPersonQuery = 200

// maxPersonHits is how many passages one search answers.
const maxPersonHits = 8

// SearchForPerson finds passages for the AI application of a person: from
// folders of the whole organization and of teams the person is in. SECURITY:
// the search takes the person where it takes an AI agent, so the teams are
// theirs, and folders marked restricted are never searched, whoever asks.
func (s *Service) SearchForPerson(ctx context.Context, tenantID, person shared.ID, query string) ([]kdom.Hit, error) {
	query = strings.TrimSpace(query)
	if len(kdom.Terms(query)) == 0 || utf8.RuneCountInString(query) > MaxPersonQuery {
		return nil, fmt.Errorf("%w: query needs 1 to %d characters with at least one word", shared.ErrValidation, MaxPersonQuery)
	}
	if person.IsZero() {
		return nil, fmt.Errorf("%w: a person is needed", shared.ErrForbidden)
	}
	return s.repo.Search(ctx, kdom.Retriever{TenantID: tenantID, AIAgentID: person, MaxClass: kdom.ClassInternal}, query, maxPersonHits)
}

// Record stores what a run retrieved.
func (s *Service) Record(ctx context.Context, tenantID, runID shared.ID, mode kdom.RetrievalMode, ex []kdom.RunExcerpt) error {
	index := ""
	if mode == kdom.ModeLexical {
		index = kdom.LexicalIndex
	}
	return s.repo.RecordRun(ctx, tenantID, runID, mode, index, ex)
}

// RunExcerptOrdinals lists the ordinals of the excerpts a run's bundle
// carried (kb:<n>), for resolving a worker's citations.
func (s *Service) RunExcerptOrdinals(ctx context.Context, tenantID, runID shared.ID) ([]int, error) {
	return s.repo.RunExcerptOrdinals(ctx, tenantID, runID)
}

// Citations lists a run's excerpts as the viewer may see them.
func (s *Service) Citations(ctx context.Context, tenantID, runID, viewer shared.ID, viewerAll bool) ([]kdom.Citation, kdom.RetrievalMode, error) {
	return s.repo.Citations(ctx, tenantID, runID, viewer, viewerAll)
}
