// Package retestcheck manages a finding's retest check: the custom check a
// person attaches to a finding so that its retest re-runs it.
// Design and threat model: docs/architecture/finding-retest-checks.md.
//
// The check's content lives in the organization's template library (one
// content system: versioned by content digest, approved for sensors as the
// organization's policy says, signed on delivery). This package adds the
// rules a check must pass (rules.go), approval of intrusive checks as the
// organization's scan approval says, and calibration: a check proves a fix only after the same
// version matched the finding once.
package retestcheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	dom "github.com/openctemio/openctem/server/pkg/domain/retestcheck"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/scannertemplate"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// templateTag marks the library templates created for a retest check.
const templateTag = "retest-check"

// Errors.
var (
	// ErrInvalid: the check does not pass validation (the message lists why).
	ErrInvalid = shared.NewDomainError("RETEST_CHECK_INVALID", "the retest check is not valid", shared.ErrValidation)
	// ErrNotRunnable: a check exists but cannot run now (the message says
	// why); it wraps shared.ErrValidation so a retest is refused.
	ErrNotRunnable = errors.New("the finding's retest check cannot run")
)

// FindingReader reads one finding of a tenant.
type FindingReader interface {
	GetByID(ctx context.Context, tenantID, id shared.ID) (*vulnerability.Finding, error)
}

// TemplateStore is the template library (an adapter over the scanner
// template service, so creating and editing a check's template goes
// through the same validation, quota and approval for sensors as any
// upload). Every method is tenant-scoped.
type TemplateStore interface {
	Get(ctx context.Context, tenantID, templateID shared.ID) (*scannertemplate.ScannerTemplate, error)
	Create(ctx context.Context, tenantID, userID shared.ID, name string, content []byte, tags []string) (*scannertemplate.ScannerTemplate, error)
	UpdateContent(ctx context.Context, tenantID, templateID, userID shared.ID, content []byte) (*scannertemplate.ScannerTemplate, error)
	Delete(ctx context.Context, tenantID, templateID shared.ID) error
}

// AuditLogger writes audit events.
type AuditLogger interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// ScanApproval applies the organization's scan approval (mode and rules) to
// a scan's facts (*scangov.Service in internal/app/scangov).
type ScanApproval interface {
	Evaluate(ctx context.Context, tenantID shared.ID, f scangov.Facts, userID string) (scangov.Evaluation, error)
}

// AssetReader reads one asset of a tenant (the facts the scan approval
// rules read about a check's target).
type AssetReader interface {
	GetByID(ctx context.Context, tenantID, id shared.ID) (*asset.Asset, error)
}

// Service manages retest checks.
type Service struct {
	repo         dom.Repository
	findings     FindingReader
	templates    TemplateStore
	audit        AuditLogger
	scanApproval ScanApproval
	assets       AssetReader
	now          func() time.Time
	logger       *logger.Logger
}

// SetScanApproval wires the organization's scan approval, which decides
// whether an intrusive check needs a person other than its author: Off
// lets the author approve it, On lets the rules decide, Strict always asks
// a second person. Without it every intrusive check needs a second person
// (fail closed). assets may be nil (the rules then see no asset facts).
func (s *Service) SetScanApproval(a ScanApproval, assets AssetReader) {
	s.scanApproval, s.assets = a, assets
}

// NewService wires the service.
func NewService(repo dom.Repository, findings FindingReader, templates TemplateStore, audit AuditLogger, log *logger.Logger) *Service {
	return &Service{repo: repo, findings: findings, templates: templates, audit: audit, now: time.Now,
		logger: log.With("service", "retest_check")}
}

// SetClock replaces the clock (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// Input is what a person submits: a nuclei template (Content), a declarative
// assertion, or a library template to reuse (TemplateID).
type Input struct {
	Kind       dom.Kind
	Name       string
	Content    string
	Assertion  *dom.HTTPAssertion
	TemplateID string
}

// Validation is the outcome of validating an Input.
type Validation struct {
	Valid            bool
	Issues           []dom.Issue
	Tier             string
	TierReason       string
	Capabilities     []string
	Content          string
	ApprovalRequired bool
	// resolved state for Save.
	content  []byte
	analysis *Analysis
	library  *scannertemplate.ScannerTemplate
}

// View is a check with its template.
type View struct {
	Check    *dom.Check
	Template *scannertemplate.ScannerTemplate
}

// Digest is the check's current content digest.
func (v *View) Digest() string { return v.Template.ContentDigest() }

// Get returns the finding's check (nil when it has none).
func (s *Service) Get(ctx context.Context, tenantID, findingID shared.ID) (*View, error) {
	if _, err := s.findings.GetByID(ctx, tenantID, findingID); err != nil {
		return nil, err
	}
	c, err := s.repo.GetByFinding(ctx, tenantID, findingID)
	if errors.Is(err, shared.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t, err := s.templates.Get(ctx, tenantID, c.TemplateID)
	if err != nil {
		return nil, fmt.Errorf("read the check's template: %w", err)
	}
	return &View{Check: c, Template: t}, nil
}

// Validate checks an input without saving anything.
func (s *Service) Validate(ctx context.Context, tenantID, findingID shared.ID, in Input) (*Validation, error) {
	if _, err := s.findings.GetByID(ctx, tenantID, findingID); err != nil {
		return nil, err
	}
	return s.validate(ctx, tenantID, findingID, in)
}

func (s *Service) validate(ctx context.Context, tenantID, findingID shared.ID, in Input) (*Validation, error) {
	v := &Validation{}
	fail := func(field, code, msg string) (*Validation, error) {
		v.Issues = append(v.Issues, dom.Issue{Field: field, Code: code, Message: msg})
		return v, nil
	}
	if len(in.Name) > 200 {
		return fail("name", "NAME", "the name is longer than 200 characters")
	}
	switch {
	case !in.Kind.Valid():
		return fail("kind", "KIND", "kind must be nuclei or http_assertion")
	case in.Kind == dom.KindHTTPAssertion:
		if in.Assertion == nil || in.Content != "" || in.TemplateID != "" {
			return fail("assertion", "ASSERTION", "an http_assertion check takes an assertion only")
		}
		if issues := in.Assertion.Validate(); len(issues) > 0 {
			// Fields are named from the request body ("assertion.path").
			for i := range issues {
				issues[i].Field = "assertion." + issues[i].Field
			}
			v.Issues = issues
			return v, nil
		}
		content, err := in.Assertion.Compile(findingID.String())
		if err != nil {
			return fail("assertion", "ASSERTION", err.Error())
		}
		v.content = content
	case in.TemplateID != "":
		if in.Content != "" || in.Assertion != nil {
			return fail("template_id", "TEMPLATE", "a library template is reused as it is; send no content")
		}
		id, err := shared.IDFromString(in.TemplateID)
		if err != nil {
			return fail("template_id", "TEMPLATE", "invalid template id")
		}
		t, err := s.templates.Get(ctx, tenantID, id)
		if errors.Is(err, shared.ErrNotFound) {
			return fail("template_id", "TEMPLATE", "no such template in this organization")
		}
		if err != nil {
			return nil, err
		}
		if t.TemplateType != scannertemplate.TemplateTypeNuclei || !t.Status.IsUsable() {
			return fail("template_id", "TEMPLATE", "only an active nuclei template can be a retest check")
		}
		v.content, v.library = t.Content, t
	default:
		if in.Assertion != nil || strings.TrimSpace(in.Content) == "" {
			return fail("content", "CONTENT", "a nuclei check takes the template content")
		}
		v.content = []byte(in.Content)
	}
	a := AnalyzeTemplate(ctx, v.content)
	v.analysis = a
	v.Issues = append(v.Issues, a.Issues...)
	if a.Valid() && a.NucleiID == "" {
		v.Issues = append(v.Issues, dom.Issue{Field: "id", Code: "ID", Message: "the template has no id"})
	}
	v.Tier, v.TierReason, v.Capabilities = a.Tier, a.TierReason, a.Capabilities
	v.Content = string(v.content)
	v.ApprovalRequired = a.Tier == dom.TierT2
	v.Valid = len(v.Issues) == 0
	return v, nil
}

// Save attaches or replaces the finding's check, written by actor.
func (s *Service) Save(ctx context.Context, actx auditapp.AuditContext, tenantID, findingID, actor shared.ID, in Input) (*View, error) {
	if _, err := s.findings.GetByID(ctx, tenantID, findingID); err != nil {
		return nil, err
	}
	val, err := s.validate(ctx, tenantID, findingID, in)
	if err != nil {
		return nil, err
	}
	if !val.Valid {
		return nil, invalid(val.Issues)
	}
	prev, err := s.repo.GetByFinding(ctx, tenantID, findingID)
	if err != nil && !errors.Is(err, shared.ErrNotFound) {
		return nil, err
	}
	var prevDigest string
	var prevTemplate *scannertemplate.ScannerTemplate
	if prev != nil {
		if prevTemplate, err = s.templates.Get(ctx, tenantID, prev.TemplateID); err == nil {
			prevDigest = prevTemplate.ContentDigest()
		}
	}

	now := s.now().UTC()
	c := prev
	if c == nil {
		c = &dom.Check{ID: shared.NewID(), TenantID: tenantID, FindingID: findingID, CreatedBy: &actor, CreatedAt: now}
	}
	var tmpl *scannertemplate.ScannerTemplate
	var orphan *shared.ID // a template the check owned and no longer uses
	switch {
	case val.library != nil:
		tmpl = val.library
		if prev != nil && prev.OwnsTemplate && prev.TemplateID != tmpl.ID {
			id := prev.TemplateID
			orphan = &id
		}
		c.OwnsTemplate = false
	case prev != nil && prev.OwnsTemplate && prevTemplate != nil:
		tmpl = prevTemplate
		if prevDigest != "sha256:"+sha256Hex(val.content) {
			if tmpl, err = s.templates.UpdateContent(ctx, tenantID, prev.TemplateID, actor, val.content); err != nil {
				return nil, err
			}
		}
	default:
		name := strings.TrimSpace(in.Name)
		if name == "" {
			name = dom.TemplateIDFor(findingID.String())
		}
		if tmpl, err = s.templates.Create(ctx, tenantID, actor, name, val.content, []string{templateTag}); err != nil {
			return nil, err
		}
		c.OwnsTemplate = true
	}
	c.TemplateID = tmpl.ID
	c.Kind = in.Kind
	if val.library != nil {
		c.Kind = dom.KindNuclei
	}
	c.Assertion = nil
	if c.Kind == dom.KindHTTPAssertion {
		c.Assertion = in.Assertion
	}
	c.Tier, c.TierReason = val.Tier, val.TierReason
	if tmpl.ContentDigest() != prevDigest {
		c.ContentChanged(&actor)
	}
	c.UpdatedBy, c.UpdatedAt = &actor, now
	if err := s.repo.Upsert(ctx, c); err != nil {
		return nil, err
	}
	if orphan != nil {
		s.dropOwnedTemplate(ctx, tenantID, *orphan)
	}
	s.auditEvent(ctx, actx, auditdom.ActionFindingRetestCheckSaved, c, tmpl, "Retest check saved")
	s.logger.Info("retest check saved", "tenant_id", tenantID.String(), "finding_id", findingID.String(),
		"template_id", tmpl.ID.String(), "digest", tmpl.ContentDigest(), "tier", c.Tier)
	return &View{Check: c, Template: tmpl}, nil
}

// Remove detaches the finding's check. A template created for it is
// deleted when no other check uses it; a library template stays.
func (s *Service) Remove(ctx context.Context, actx auditapp.AuditContext, tenantID, findingID shared.ID) error {
	v, err := s.Get(ctx, tenantID, findingID)
	if err != nil {
		return err
	}
	if v == nil {
		return fmt.Errorf("%w: the finding has no retest check", shared.ErrNotFound)
	}
	if err := s.repo.Delete(ctx, tenantID, findingID); err != nil {
		return err
	}
	if v.Check.OwnsTemplate {
		s.dropOwnedTemplate(ctx, tenantID, v.Check.TemplateID)
	}
	s.auditEvent(ctx, actx, auditdom.ActionFindingRetestCheckRemoved, v.Check, v.Template, "Retest check removed")
	return nil
}

// Approve records actor's approval of the check's current version (an
// intrusive check runs only once its current version is approved). Who may
// approve follows the organization's scan approval, as intrusive scope
// entries do: under Off the author approves (and so runs) their own check;
// under On the rules decide, and a check no rule catches is the author's
// to approve; under Strict, or when a rule catches it, a second person
// approves it, never the author of this version or of the template's
// content. The route requires scope:approve and the re-verification the
// organization's step-up policy asks for; every approval is audited with
// the rule that applied.
func (s *Service) Approve(ctx context.Context, actx auditapp.AuditContext, tenantID, findingID, actor shared.ID) (*View, error) {
	v, err := s.Get(ctx, tenantID, findingID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, fmt.Errorf("%w: the finding has no retest check", shared.ErrNotFound)
	}
	if v.Check.Approved(v.Digest()) && v.Check.NeedsApproval() {
		return v, nil
	}
	if !v.Check.NeedsApproval() {
		return nil, dom.ErrApprovalNotNeeded
	}
	gov := s.approvalRule(ctx, tenantID, findingID, actor)
	author := v.Check.AuthorID != nil && *v.Check.AuthorID == actor
	if a := v.Template.ContentAuthorID; a != nil && *a == actor {
		author = true
	}
	now := s.now().UTC()
	if gov.secondPerson {
		// Neither the person who attached this version nor the author of
		// the template's content approves it.
		if author {
			return nil, dom.ErrAuthorCannotApprove
		}
		err = v.Check.Approve(actor, v.Digest(), now)
	} else {
		err = v.Check.ApproveAlone(actor, v.Digest(), now)
	}
	if err != nil {
		return nil, err
	}
	if err := s.repo.Upsert(ctx, v.Check); err != nil {
		return nil, err
	}
	msg := "Retest check approved"
	if author {
		msg = "Retest check approved by its author: the organization's scan approval does not ask a second person for it"
	}
	s.auditEventWith(ctx, actx, auditdom.ActionFindingRetestCheckApproved, v.Check, v.Template, msg, map[string]any{
		"rule":            "scan_approval",
		"policy":          string(gov.mode),
		"second_person":   gov.secondPerson,
		"decided_alone":   author,
		"matched_rule_id": gov.decisive,
	})
	return v, nil
}

// approvalDecision is how the organization's scan approval answers an
// intrusive check: its mode, whether a person other than the author must
// approve, and the rule that asked for one (On).
type approvalDecision struct {
	mode         scangov.Mode
	secondPerson bool
	decisive     string
}

// approvalRule evaluates the organization's scan approval for an intrusive
// check on the finding, approved by actor. Not wired, or unreadable: a
// second person (fail closed, mode strict).
func (s *Service) approvalRule(ctx context.Context, tenantID, findingID, actor shared.ID) approvalDecision {
	closed := approvalDecision{mode: scangov.ModeStrict, secondPerson: true}
	if s.scanApproval == nil {
		return closed
	}
	facts := scangov.Facts{IntensityTier: 2, Tools: []string{"nuclei"}, TargetCount: 1, WidestCIDRPrefix: -1,
		SensorPlacement: "auto", At: s.now().UTC()}
	if s.assets != nil {
		f, err := s.findings.GetByID(ctx, tenantID, findingID)
		if err != nil {
			s.logger.Warn("retest check approval: read the finding", "error", logger.SanitizeError(err))
			return closed
		}
		if id := f.AssetID(); !id.IsZero() {
			a, err := s.assets.GetByID(ctx, tenantID, id)
			if err != nil {
				s.logger.Warn("retest check approval: read the asset", "error", logger.SanitizeError(err))
				return closed
			}
			facts.AssetTags, facts.MaxCriticality, facts.CrownJewel = a.Tags(), string(a.Criticality()), a.IsCrownJewel()
		}
	}
	ev, err := s.scanApproval.Evaluate(ctx, tenantID, facts, actor.String())
	if err != nil {
		s.logger.Warn("retest check approval: scan approval unreadable; a second person approves", "error", logger.SanitizeError(err))
		return closed
	}
	d := approvalDecision{mode: ev.Mode.Normalized(), decisive: ev.Decisive}
	switch d.mode {
	case scangov.ModeOff:
		d.secondPerson = false
	case scangov.ModeOn:
		d.secondPerson = ev.Required
	default:
		d.secondPerson = true
	}
	return d
}

// Runnable is a check ready to be sent with a retest.
type Runnable struct {
	CheckID      shared.ID
	TemplateID   shared.ID
	TemplateName string
	// NucleiID is the template's id: the retest item's rule id.
	NucleiID string
	Content  []byte
	Digest   string
	// Path is the first request's path on the target: the endpoint the
	// re-run must prove it requested.
	Path string
}

// RunnableCheck returns the finding's check when it can run now, (nil, nil)
// when the finding has none, or an error wrapping ErrNotRunnable (and
// shared.ErrValidation) that says why it cannot. The content is checked
// again with today's rules: a check never runs on an earlier verdict.
func (s *Service) RunnableCheck(ctx context.Context, tenantID, findingID shared.ID) (*Runnable, error) {
	c, err := s.repo.GetByFinding(ctx, tenantID, findingID)
	if errors.Is(err, shared.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t, err := s.templates.Get(ctx, tenantID, c.TemplateID)
	if err != nil {
		return nil, notRunnable("its template cannot be read")
	}
	if t.TemplateType != scannertemplate.TemplateTypeNuclei || !t.Status.IsUsable() {
		return nil, notRunnable("its template is not an active nuclei template")
	}
	a := AnalyzeTemplate(ctx, t.Content)
	if !a.Valid() || a.NucleiID == "" {
		return nil, notRunnable("its template no longer passes validation")
	}
	digest := t.ContentDigest()
	c.Tier = a.Tier
	if !c.Approved(digest) {
		return nil, notRunnable("it is intrusive and its current version is not approved by a second person")
	}
	if !t.ApprovedForSensors() {
		return nil, notRunnable("its template version awaits approval for sensors")
	}
	return &Runnable{CheckID: c.ID, TemplateID: t.ID, TemplateName: t.Name, NucleiID: a.NucleiID,
		Content: t.Content, Digest: digest, Path: a.FirstPath}, nil
}

// CalibratedDigest is the digest that matched the check's finding once ("" when
// none, or the check is gone).
func (s *Service) CalibratedDigest(ctx context.Context, tenantID, findingID, checkID shared.ID) (string, error) {
	c, err := s.repo.GetByFinding(ctx, tenantID, findingID)
	if errors.Is(err, shared.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if c.ID != checkID {
		return "", nil
	}
	return c.CalibratedDigest, nil
}

// MarkCalibrated records that digest matched the check's finding.
func (s *Service) MarkCalibrated(ctx context.Context, tenantID, checkID shared.ID, digest string) error {
	return s.repo.MarkCalibrated(ctx, tenantID, checkID, digest, s.now().UTC())
}

func (s *Service) dropOwnedTemplate(ctx context.Context, tenantID, templateID shared.ID) {
	n, err := s.repo.CountByTemplate(ctx, tenantID, templateID)
	if err != nil || n > 0 {
		return
	}
	if err := s.templates.Delete(ctx, tenantID, templateID); err != nil {
		s.logger.Warn("retest check template not deleted", "template_id", templateID.String(), "error", err)
	}
}

func (s *Service) auditEvent(ctx context.Context, actx auditapp.AuditContext, action auditdom.Action,
	c *dom.Check, t *scannertemplate.ScannerTemplate, msg string,
) {
	s.auditEventWith(ctx, actx, action, c, t, msg, nil)
}

func (s *Service) auditEventWith(ctx context.Context, actx auditapp.AuditContext, action auditdom.Action,
	c *dom.Check, t *scannertemplate.ScannerTemplate, msg string, extra map[string]any,
) {
	if s.audit == nil {
		return
	}
	actx.TenantID = c.TenantID.String()
	event := auditapp.NewSuccessEvent(action, auditdom.ResourceTypeFinding, c.FindingID.String()).
		WithMessage(msg).
		WithMetadata("retest_check_id", c.ID.String()).
		WithMetadata("template_id", t.ID.String()).
		WithMetadata("template_name", t.Name).
		WithMetadata("digest", t.ContentDigest()).
		WithMetadata("kind", string(c.Kind)).
		WithMetadata("tier", c.Tier)
	for k, v := range extra {
		event = event.WithMetadata(k, v)
	}
	if err := s.audit.LogEvent(ctx, actx, event); err != nil {
		s.logger.Warn("failed to audit retest check", "finding_id", c.FindingID.String(), "error", err)
	}
}

func notRunnable(why string) error {
	return fmt.Errorf("%w: %w: %s", shared.ErrValidation, ErrNotRunnable, why)
}

func invalid(issues []dom.Issue) error {
	msgs := make([]string, 0, len(issues))
	for _, i := range issues {
		msgs = append(msgs, i.Field+": "+i.Message)
	}
	return &shared.DomainError{Code: ErrInvalid.Code, Message: ErrInvalid.Message + ": " + strings.Join(msgs, "; "), Err: ErrInvalid.Err}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
