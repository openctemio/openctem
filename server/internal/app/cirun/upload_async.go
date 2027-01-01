package cirun

// A CI run's results are accepted fast and applied by the ingest worker
// (docs/rfcs/RFC-122-ingest-receipts.md, "Accept fast, apply async";
// docs/rfcs/RFC-051-ci-runner-identity-and-gate.md).
//
// POST /ci/runs/{id}/results checks what it can cheaply (a CTIS report is
// decoded and must name only the run's repository; a tool export is only
// recognized), takes one of the run's report slots, stores the raw body
// sealed and enqueues one ci_results job, then answers 202 with the upload
// id. The worker applies the job exactly as the request used to, records
// the run's sightings and the decided results the job may hide, and deletes
// the raw body. The gate waits for the run's jobs (Evaluate) and fails a
// run whose upload could not be applied.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/ctis/v2"
	"github.com/openctemio/ctis/v2/importer"

	"github.com/openctemio/openctem/server/internal/app/findingimport"
	appimportmapping "github.com/openctemio/openctem/server/internal/app/importmapping"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/app/ingestqueue"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// UploadQueue is the ingest queue (ingestqueue.Queue).
type UploadQueue interface {
	StagePart(ctx context.Context, tenantID, jobID shared.ID, part int, name string, body []byte) error
	Admit(ctx context.Context, tenantID shared.ID) error
	Commit(ctx context.Context, job *ingestjob.Job, admit func() error) (*ingestjob.Job, bool, error)
	Get(ctx context.Context, tenantID, id shared.ID, kind ingestjob.Kind) (*ingestjob.Job, error)
	SourceState(ctx context.Context, tenantID shared.ID, kind ingestjob.Kind, sourceRef string) (pending int, dead []string, err error)
	// Unfinished lists the sources' upload jobs that are not finished.
	Unfinished(ctx context.Context, kind ingestjob.Kind, sources []ingestjob.SourceKey) ([]ingestjob.Unfinished, error)
	Parts(ctx context.Context, job *ingestjob.Job) ([]ingestqueue.OpenedPart, error)
	Done(ctx context.Context, job *ingestjob.Job) error
}

// VEXApplier applies the statements of a VEX document a run uploaded
// (findingimport.Service).
type VEXApplier interface {
	ApplyVEXStatements(ctx context.Context, req findingimport.Request, stmts []importer.VEXStatement) (*findingimport.VEXSummary, error)
}

// SetUploadQueue enables CI result uploads: without a queue every upload is
// refused (nothing is applied in the request any more). vex applies VEX
// documents (nil refuses them).
func (s *Service) SetUploadQueue(q UploadQueue, vex VEXApplier) { s.uploads, s.vex = q, vex }

// Errors of an upload.
var (
	// ErrUploadsUnavailable: no upload queue is wired.
	ErrUploadsUnavailable = errors.New("CI result uploads are not available")
	// ErrInvalidReport: the body is neither a CTIS report nor a tool export.
	ErrInvalidReport = fmt.Errorf("%w: invalid CTIS report", shared.ErrValidation)
	// ErrReportUpgrade: a CTIS 1.x document or the {"report": ...} envelope
	// of the 1.x CI integration; the platform reads the CTIS 2.0 document
	// itself only.
	ErrReportUpgrade = fmt.Errorf("%w: not a CTIS 2.0 document", shared.ErrValidation)
	// ErrUploadsPending: the run still has uploads being applied; ask for
	// the verdict again shortly.
	ErrUploadsPending = errors.New("the run's uploads are still being applied")
)

// Public error codes of a CI upload that failed for good.
const (
	UploadErrorUnreadable = cirun.UploadErrorUnreadable
	// UploadErrorNotStorable: a report that was valid when it was accepted
	// was refused when it was stored. The job sent nothing wrong; the
	// server log has the reason.
	UploadErrorNotStorable  = cirun.UploadErrorNotStorable
	UploadErrorTooLarge     = cirun.UploadErrorTooLarge
	UploadErrorOutOfScope   = cirun.UploadErrorOutOfScope
	UploadErrorRunEvaluated = cirun.UploadErrorRunEvaluated
	UploadErrorRunGone      = "run_not_found"
	UploadErrorVEXRefused   = cirun.UploadErrorVEXRefused
	// UploadErrorMappingGone: the import mapping version pinned when the
	// upload was accepted is no longer there (deleted or renamed).
	UploadErrorMappingGone = cirun.UploadErrorMappingGone
)

// uploadEnvelope is what the worker needs besides the raw body.
type uploadEnvelope struct {
	// Export: the body is a tool export (SARIF, an SBOM, a ZIP ...), not a
	// CTIS report.
	Export bool `json:"export"`
	// Mapping, when set, is the import mapping version the file is
	// converted through, pinned at accept (an export only).
	Mapping *MappingPin `json:"mapping,omitempty"`
}

// MappingPin names one exact import mapping version, as resolved at accept.
type MappingPin = findingimport.MappingPin

// MappingResolver resolves a pinned mapping version in an organization
// (importmapping.Service).
type MappingResolver = findingimport.MappingResolver

// SetMappingResolver enables uploads through an import mapping.
func (s *Service) SetMappingResolver(m MappingResolver) { s.mappings = m }

// UploadResult is what an applied upload did, as the status read returns
// it (the same fields the upload answered with when it was applied in the
// request).
type UploadResult struct {
	ScanID            string   `json:"scan_id"`
	AssetsCreated     int      `json:"assets_created"`
	AssetsUpdated     int      `json:"assets_updated"`
	FindingsCreated   int      `json:"findings_created"`
	FindingsUpdated   int      `json:"findings_updated"`
	FindingsSkipped   int      `json:"findings_skipped"`
	CVEsCreated       int      `json:"cves_created"`
	CVEsUpdated       int      `json:"cves_updated"`
	Errors            []string `json:"errors,omitempty"`
	AssetsLimited     int      `json:"assets_limited,omitempty"`
	ReopensWithheld   int      `json:"reopens_withheld,omitempty"`
	AssetsSkippedExcl int      `json:"assets_skipped_excluded,omitempty"`
	// Known lists the uploaded results that carry a decision the gate
	// honors, by index in the CTIS report (a CTIS upload only).
	Known          []cirun.KnownFinding `json:"known"`
	KnownTotal     int                  `json:"known_total"`
	KnownTruncated bool                 `json:"known_truncated,omitempty"`
	// Files of a tool export with their format or error.
	Files []ExportFile `json:"files,omitempty"`
	// FindingsDroppedOutOfScope counts an export's findings filed on an
	// asset other than the run's repository.
	FindingsDroppedOutOfScope int `json:"findings_dropped_out_of_scope,omitempty"`
	// VEXStored counts findings a VEX statement was stored on.
	VEXStored int `json:"vex_stored,omitempty"`
	// PackagesKeptOnRun counts the packages that stay on this run instead of
	// going to the repository's package list; KeptPackages lists their
	// package URLs (at most 500) and PackagesNote says why.
	PackagesKeptOnRun int      `json:"packages_kept_on_run,omitempty"`
	KeptPackages      []string `json:"kept_packages,omitempty"`
	PackagesNote      string   `json:"packages_note,omitempty"`
}

// ExportFile is one converted file of a run's tool export.
type ExportFile struct {
	Name   string `json:"name"`
	Format string `json:"format,omitempty"`
	Error  *struct {
		Kind    string `json:"kind"`
		Message string `json:"message"`
		Line    int    `json:"line,omitempty"`
		Column  int    `json:"column,omitempty"`
	} `json:"error,omitempty"`
}

// UploadReceipt is the state of one upload of a run.
type UploadReceipt struct {
	UploadID  shared.ID
	Status    ingestqueue.Status
	ErrorCode string
	// Replayed: the same body was already uploaded to this run; this is
	// that upload.
	Replayed bool
	// Result is set once the upload was applied.
	Result *UploadResult
}

// DecodeReport reads a CTIS 2.0 document, the body itself (no envelope),
// refusing fields outside the contract. The bounded I-JSON pre-pass runs
// first: nothing is decoded until the document's item counts are within
// ingest.CIReportBounds. A CTIS 1.x document, or the {"report": ...} envelope
// of the 1.x CI integration, is ErrReportUpgrade; anything else that does not
// decode and validate is ErrInvalidReport.
func DecodeReport(body []byte) (*ctis.Report, error) {
	// Depth and item counts first: no parse, not even of the top level,
	// before the body is within bounds.
	if err := ingest.CheckIJSONBounded(body, protov2.DefaultMaxJSONDepth, ingest.CIReportBounds); err != nil {
		return nil, ErrInvalidReport
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) == nil {
		if _, wrapped := top["report"]; wrapped {
			return nil, ErrReportUpgrade
		}
	}
	report, err := ingest.DecodeStrictReport(body, protov2.DefaultMaxJSONDepth, ingest.CIReportBounds)
	switch {
	case errors.Is(err, ingest.ErrCTISVersion):
		return nil, ErrReportUpgrade
	case err != nil:
		return nil, ErrInvalidReport
	}
	return report, nil
}

// uploadPrincipal names a run as the submitter of its uploads.
func uploadPrincipal(runID shared.ID) string { return "run:" + runID.String() }

// AcceptUpload stores a run's upload and enqueues it. A CTIS report is
// decoded and scoped first, so a malformed report (ErrInvalidReport) or one
// naming another asset (ErrReportOutOfScope) is refused at once; a tool
// export is converted by the worker. The same body uploaded to the run
// again is the same upload (Replayed).
func (s *Service) AcceptUpload(ctx context.Context, run *cirun.Run, body []byte, export bool, pin *MappingPin) (*UploadReceipt, error) {
	if s.uploads == nil {
		return nil, ErrUploadsUnavailable
	}
	if run == nil {
		return nil, cirun.ErrRunNotFound
	}
	if err := s.reopenForAttempt(ctx, run); err != nil {
		return nil, err
	}
	// A tool export is converted by the worker; a gate waits on it.
	lane := ingestjob.LaneInteractive
	if pin != nil {
		export = true
	}
	if !export {
		report, err := DecodeReport(body)
		if err != nil {
			return nil, err
		}
		if err := ScopeReport(report, run); err != nil {
			return nil, err
		}
		lane = s.uploadLane(ctx, report)
	}
	env, err := json.Marshal(uploadEnvelope{Export: export, Mapping: pin})
	if err != nil {
		return nil, err
	}
	// Back-pressure before anything is stored: a tenant at its queue limit
	// writes no sealed body (Commit checks again against the stored queue).
	if err := s.uploads.Admit(ctx, run.TenantID); err != nil {
		return nil, err
	}
	keyed := body
	if pin != nil {
		keyed = append(append([]byte(nil), body...), "\x00"+pin.ID+"\x00"+pin.Format...)
	}
	digest := sha256.Sum256(keyed)
	job := ingestjob.NewUploadJob(shared.NewID(), run.TenantID, ingestjob.KindCIResults, run.ID.String(),
		uploadPrincipal(run.ID), "ci:"+run.ID.String(), env, digest[:])
	// The uploads of one repository are applied one at a time: concurrent
	// jobs of a CI matrix never write the same rows together.
	job.Route(lane, ingestjob.ScopeKey(run.TenantID, "repo", run.RepositoryAssetID.String()))
	if err := s.uploads.StagePart(ctx, run.TenantID, job.ID(), 0, "results", body); err != nil {
		return nil, fmt.Errorf("store CI upload: %w", err)
	}
	// The run status and report count on run are the snapshot of the token
	// lookup; the slot is taken atomically against the stored run, so
	// concurrent uploads cannot pass the cap or land after the verdict.
	stored, created, err := s.uploads.Commit(ctx, job, func() error {
		return s.repo.ReserveRunReport(ctx, run.TenantID, run.ID)
	})
	if err != nil {
		return nil, err
	}
	return &UploadReceipt{UploadID: stored.ID(), Status: ingestqueue.StatusOf(stored), ErrorCode: stored.PublicError(),
		Replayed: !created, Result: uploadResultOf(stored)}, nil
}

// UploadStatus returns the state of one of the run's uploads, waiting up to
// wait (bounded by ingestqueue.MaxWait) for it to finish. An upload of
// another run or tenant is cirun.ErrRunNotFound.
func (s *Service) UploadStatus(ctx context.Context, run *cirun.Run, uploadID shared.ID, wait time.Duration) (*UploadReceipt, error) {
	if s.uploads == nil {
		return nil, ErrUploadsUnavailable
	}
	job, err := s.runUpload(ctx, run, uploadID)
	if err != nil {
		return nil, err
	}
	if wait > 0 && !job.Status().IsTerminal() {
		source := ingestjob.SourceKey{TenantID: run.TenantID, SourceRef: run.ID.String()}
		switch err := s.awaitUploads(ctx, source, job.ID(), min(wait, ingestqueue.MaxWait)); {
		case err == nil:
			if job, err = s.runUpload(ctx, run, uploadID); err != nil {
				return nil, err
			}
		case !errors.Is(err, ErrUploadsPending):
			return nil, err
		}
	}
	return &UploadReceipt{UploadID: job.ID(), Status: ingestqueue.StatusOf(job), ErrorCode: job.PublicError(),
		Result: uploadResultOf(job)}, nil
}

// runUpload reads the run's upload job.
func (s *Service) runUpload(ctx context.Context, run *cirun.Run, uploadID shared.ID) (*ingestjob.Job, error) {
	job, err := s.uploads.Get(ctx, run.TenantID, uploadID, ingestjob.KindCIResults)
	if errors.Is(err, shared.ErrNotFound) {
		return nil, cirun.ErrRunNotFound
	}
	if err != nil {
		return nil, err
	}
	if job.SourceRef() != run.ID.String() {
		return nil, cirun.ErrRunNotFound
	}
	return job, nil
}

func uploadResultOf(job *ingestjob.Job) *UploadResult {
	if job.Status() != ingestjob.StatusCompleted || len(job.Result()) == 0 {
		return nil
	}
	var r UploadResult
	if json.Unmarshal(job.Result(), &r) != nil {
		return nil
	}
	return &r
}

// waitForUploads waits up to the configured bound for the run's uploads to
// be applied and returns the error code of each that failed for good. Uploads
// still pending after the wait, or when no more calls may wait, are
// ErrUploadsPending: the verdict is never computed over part of the run's
// results.
func (s *Service) waitForUploads(ctx context.Context, run *cirun.Run) ([]string, error) {
	if s.uploads == nil {
		return nil, nil
	}
	deadline := s.now().Add(s.cfg.gateUploadWait())
	if dl, ok := ctx.Deadline(); ok && dl.Add(-2*time.Second).Before(deadline) {
		deadline = dl.Add(-2 * time.Second)
	}
	source := ingestjob.SourceKey{TenantID: run.TenantID, SourceRef: run.ID.String()}
	for {
		pending, dead, err := s.uploads.SourceState(ctx, run.TenantID, ingestjob.KindCIResults, source.SourceRef)
		if err != nil {
			return nil, fmt.Errorf("read the run's uploads: %w", err)
		}
		if pending == 0 {
			return dead, nil
		}
		left := deadline.Sub(s.now())
		if left <= 0 {
			return nil, ErrUploadsPending
		}
		if err := s.awaitUploads(ctx, source, shared.ID{}, left); err != nil {
			return nil, err
		}
	}
}

// awaitUploads waits until the run's upload job (zero: all of them) is
// finished. ErrUploadsPending: not within wait, or no more calls may wait.
func (s *Service) awaitUploads(ctx context.Context, source ingestjob.SourceKey, job shared.ID, wait time.Duration) error {
	w, ok := s.waits.join(ctx, s.uploads, source, job)
	if !ok {
		return ErrUploadsPending
	}
	defer s.waits.leave(w)
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-w.done:
		return nil
	case <-t.C:
	case <-ctx.Done():
	}
	return ErrUploadsPending
}

// ProcessUploadJob applies a queued upload (the ingest worker, kind
// ci_results).
func (s *Service) ProcessUploadJob(ctx context.Context, job *ingestjob.Job) ([]byte, error) {
	if s.uploads == nil {
		return nil, ErrUploadsUnavailable
	}
	runID, err := shared.IDFromString(job.SourceRef())
	if err != nil {
		return nil, ingestjob.Permanent(UploadErrorRunGone, err)
	}
	run, err := s.repo.GetRun(ctx, job.TenantID(), runID)
	if errors.Is(err, shared.ErrNotFound) {
		return nil, ingestjob.Permanent(UploadErrorRunGone, err)
	}
	if err != nil {
		return nil, err
	}
	var env uploadEnvelope
	if err := json.Unmarshal(job.Payload(), &env); err != nil {
		return nil, ingestjob.Permanent(UploadErrorUnreadable, err)
	}
	parts, err := s.uploads.Parts(ctx, job)
	if err != nil {
		return nil, err
	}
	body := parts[0].Body
	var res *UploadResult
	if env.Export {
		var mp *appimportmapping.Resolved
		if env.Mapping != nil {
			// The job's organization (the stored row), never the envelope's.
			if mp, err = findingimport.ResolvePin(ctx, s.mappings, job.TenantID(), env.Mapping, UploadErrorMappingGone); err != nil {
				return nil, err
			}
		}
		res, err = s.applyExport(ctx, run, body, mp)
	} else {
		res, err = s.applyCTIS(ctx, run, body)
	}
	if err != nil {
		if cause := ingest.ErrorCause(err); cause != "" {
			s.log.Warn("ci upload refused by the report check", "job_id", job.ID().String(), "run_id", job.SourceRef(),
				"error", logger.SanitizeError(errors.New(cause)))
		}
		return nil, classifyUploadError(err, !env.Export)
	}
	out, err := json.Marshal(res)
	if err != nil {
		return nil, err
	}
	// The raw report is deleted when the worker records the job completed
	// (IngestJobRepository.Complete), not here: a crash before that
	// re-applies the upload instead of failing an applied one.
	return out, nil
}

// DeadLetter records an upload that failed for good on the run: the gate
// reads it from the queue (waitForUploads) and fails the run.
func (s *Service) DeadLetter(ctx context.Context, job *ingestjob.Job, publicErr string) {
	s.log.Warn("ci upload failed for good", "job_id", job.ID().String(), "run_id", job.SourceRef(), "code", publicErr)
}

// classifyUploadError turns an apply error a retry cannot fix into a
// permanent job error with a fixed code. accepted: the report passed the same
// checks when it was accepted (a CTIS document, not a tool export), so being
// invalid now is the platform's doing.
func classifyUploadError(err error, accepted bool) error {
	var perm *ingestjob.PermanentError
	var de *shared.DomainError
	switch {
	case errors.As(err, &perm):
		return err
	case errors.Is(err, ErrReportOutOfScope):
		return ingestjob.Permanent(UploadErrorOutOfScope, err)
	case errors.Is(err, cirun.ErrRunEvaluated):
		return ingestjob.Permanent(UploadErrorRunEvaluated, err)
	case errors.Is(err, cirun.ErrRunNotFound):
		return ingestjob.Permanent(UploadErrorRunGone, err)
	case errors.Is(err, ErrInvalidReport), errors.Is(err, ErrReportUpgrade):
		return ingestjob.Permanent(UploadErrorUnreadable, err)
	case errors.As(err, &de) && de.Code == ingest.CodePayloadTooLarge:
		return ingestjob.Permanent(UploadErrorTooLarge, err)
	case errors.Is(err, shared.ErrValidation):
		if accepted {
			return ingestjob.Permanent(UploadErrorNotStorable, err)
		}
		return ingestjob.Permanent(UploadErrorUnreadable, err)
	}
	return err
}

// applyCTIS applies a CTIS report of the run (its slot was reserved when
// it was accepted).
func (s *Service) applyCTIS(ctx context.Context, run *cirun.Run, body []byte) (*UploadResult, error) {
	report, err := DecodeReport(body)
	if err != nil {
		return nil, err
	}
	relativizeWorkspacePaths(report, run.Repository)
	newSecrets := 0
	out, err := s.applyReport(ctx, run, report, &newSecrets)
	s.noticeNewSecrets(ctx, run, newSecrets)
	if err != nil {
		return nil, err
	}
	res := resultOf(out)
	known, total := s.KnownFindings(ctx, run, out)
	if known == nil {
		known = []cirun.KnownFinding{}
	}
	res.Known, res.KnownTotal, res.KnownTruncated = known, total, total > len(known)
	return res, nil
}

// applyExport converts a run's tool export (the same content sniffing,
// limits and archive checks as the import endpoint) and applies each
// converted report on the run's repository. The first report uses the slot
// reserved at accept; each further one takes its own.
//
// A failed attempt gives back the further slots it took: the job is retried
// and takes them again, so a retry never uses a run's slots twice.
func (s *Service) applyExport(ctx context.Context, run *cirun.Run, body []byte, mp *appimportmapping.Resolved) (out *UploadResult, err error) {
	extra, newSecrets := 0, 0
	// One notice for the whole upload, also when a later report of it fails:
	// the secrets of the earlier ones are not new when the job is retried.
	defer func() { s.noticeNewSecrets(ctx, run, newSecrets) }()
	defer func() {
		if err != nil && extra > 0 {
			if rerr := s.repo.ReleaseRunReports(context.WithoutCancel(ctx), run.TenantID, run.ID, extra); rerr != nil {
				s.log.Warn("ci results: give back report slots", "run_id", run.ID.String(), "error", rerr)
			}
		}
	}()
	return s.applyExportSlots(ctx, run, body, &extra, &newSecrets, mp)
}

func (s *Service) applyExportSlots(ctx context.Context, run *cirun.Run, body []byte, extra, newSecrets *int, mp *appimportmapping.Resolved) (*UploadResult, error) {
	res := &UploadResult{Files: []ExportFile{}, Known: []cirun.KnownFinding{}}
	total := &ingest.Output{}
	var firstErr error
	var refusedFile *findingimport.FileError
	reports := 0
	_, refused := findingimport.Convert(ctx, findingimport.Upload{
		Name: "results", Body: bytes.NewReader(body),
		// Code reports are filed on the run's repository, whatever the file
		// names; ScopeImported then drops anything still elsewhere.
		Repository: cirun.NameWithoutPort(run.Repository), Branch: run.Branch, CommitSHA: run.CommitSHA,
		Mapping: mp,
		// A CI run may change its repository and nothing else: a recon
		// directory (hosts, endpoints) is not a CI report.
		NoBundle: true,
	}, func(c findingimport.Converted) {
		f := ExportFile{Name: c.Name}
		if c.Error != nil {
			f.Error = &struct {
				Kind    string `json:"kind"`
				Message string `json:"message"`
				Line    int    `json:"line,omitempty"`
				Column  int    `json:"column,omitempty"`
			}{Kind: c.Error.Kind, Message: c.Error.Message, Line: c.Error.Line, Column: c.Error.Column}
			if refusedFile == nil {
				refusedFile = c.Error
			}
			res.Files = append(res.Files, f)
			return
		}
		f.Format = string(c.Result.Format)
		res.Files = append(res.Files, f)
		if firstErr != nil {
			return
		}
		rep := c.Result.Report
		if len(rep.Findings) > 0 || len(rep.Dependencies) > 0 {
			relativizeWorkspacePaths(rep, run.Repository)
			dropped, err := ScopeImported(rep, run)
			res.FindingsDroppedOutOfScope += dropped
			if err == nil && reports > 0 {
				if err = s.repo.ReserveRunReport(ctx, run.TenantID, run.ID); err == nil {
					*extra++
				}
			}
			if err != nil {
				firstErr = err
				return
			}
			reports++
			out, err := s.applyReport(ctx, run, rep, newSecrets)
			if err != nil {
				firstErr = err
				return
			}
			addOutput(total, out)
		}
		if len(c.Result.VEX) > 0 {
			if s.vex == nil {
				return
			}
			// Like findings, statements belong to a run that is still being
			// judged; VEX never closes a finding.
			if run.Status == cirun.StatusEvaluated {
				firstErr = cirun.ErrRunEvaluated
				return
			}
			sum, err := s.vex.ApplyVEXStatements(ctx, findingimport.Request{
				TenantID: run.TenantID, Actor: onlyAsset(run.RepositoryAssetID), SessionID: run.ID.String(),
			}, c.Result.VEX)
			if err != nil {
				firstErr = err
				return
			}
			res.VEXStored += sum.Stored
		}
	})
	if refused != nil {
		if refused.Kind == findingimport.KindTooLarge {
			return nil, ingestjob.Permanent(UploadErrorTooLarge, errors.New(refused.Message))
		}
		return nil, ingestjob.Permanent(UploadErrorUnreadable, errors.New(refused.Message))
	}
	if firstErr != nil {
		return nil, firstErr
	}
	if len(res.Files) == 1 && refusedFile != nil {
		if refusedFile.Kind == findingimport.KindTooLarge {
			return nil, ingestjob.Permanent(UploadErrorTooLarge, errors.New(refusedFile.Message))
		}
		return nil, ingestjob.Permanent(UploadErrorUnreadable, errors.New(refusedFile.Message))
	}
	total.ReportID = run.ID.String()
	r := resultOf(total)
	r.Files, r.FindingsDroppedOutOfScope, r.VEXStored, r.Known = res.Files, res.FindingsDroppedOutOfScope, res.VEXStored, res.Known
	return r, nil
}

// onlyAsset is the data scope of a run: its repository asset only.
type onlyAsset shared.ID

func (o onlyAsset) AssetsInScope(_ context.Context, ids []shared.ID) ([]shared.ID, error) {
	out := make([]shared.ID, 0, 1)
	for _, id := range ids {
		if id == shared.ID(o) {
			out = append(out, id)
		}
	}
	return out, nil
}

func resultOf(o *ingest.Output) *UploadResult {
	return &UploadResult{
		ScanID: o.ReportID, AssetsCreated: o.AssetsCreated, AssetsUpdated: o.AssetsUpdated,
		FindingsCreated: o.FindingsCreated, FindingsUpdated: o.FindingsUpdated, FindingsSkipped: o.FindingsSkipped,
		CVEsCreated: o.CVEsCreated, CVEsUpdated: o.CVEsUpdated, Errors: o.Errors, AssetsLimited: o.AssetsLimited,
		ReopensWithheld: o.ReopensWithheld, AssetsSkippedExcl: o.AssetsSkippedExcluded,
		PackagesKeptOnRun: o.KeptPackages.Total, KeptPackages: o.KeptPackages.PURLs, PackagesNote: cmp.Or(o.KeptPackages.Note, o.PackagesNote),
	}
}

// addOutput sums the counts of one converted file's ingest.
func addOutput(t, o *ingest.Output) {
	if o == nil {
		return
	}
	t.AssetsCreated += o.AssetsCreated
	t.AssetsUpdated += o.AssetsUpdated
	t.FindingsCreated += o.FindingsCreated
	t.FindingsUpdated += o.FindingsUpdated
	t.FindingsSkipped += o.FindingsSkipped
	t.CVEsCreated += o.CVEsCreated
	t.CVEsUpdated += o.CVEsUpdated
	t.Errors = append(t.Errors, o.Errors...)
	if k := o.KeptPackages; k.Note != "" {
		t.KeptPackages.Total += k.Total
		t.KeptPackages.Note = k.Note
		room := max(0, maxKeptPackages-len(t.KeptPackages.PURLs))
		t.KeptPackages.PURLs = append(t.KeptPackages.PURLs, k.PURLs[:min(room, len(k.PURLs))]...)
	}
}

// reopenForAttempt opens an evaluated aggregate run again when a job of a
// later attempt (a retried scan job) uploads to it: that attempt is judged
// fresh, with the decisions as they are now. A job of the attempt that only
// asks for the verdict (a retried gate job) never gets here and is answered
// with the run's latest revision. A token of the judged attempt does not
// open the run (the repository checks the token is newer than the verdict);
// its upload is then refused as before (cirun.ErrRunEvaluated).
func (s *Service) reopenForAttempt(ctx context.Context, run *cirun.Run) error {
	if run.Status != cirun.StatusEvaluated || !run.Aggregate || len(run.AuthTokenHash) == 0 {
		return nil
	}
	opened, err := s.repo.ReopenForAttempt(ctx, run.TenantID, run.ID, run.AuthTokenHash)
	if err != nil {
		return fmt.Errorf("open the run for a later attempt: %w", err)
	}
	if opened {
		run.Status = cirun.StatusRunning
		s.refreshPipeline(ctx, run.TenantID, run.PipelineID)
	}
	return nil
}
