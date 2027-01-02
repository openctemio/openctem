package handler

// CI runner endpoints (docs/rfcs/RFC-051-ci-runner-identity-and-gate.md):
// the OIDC token exchange and the run-token routes a pipeline calls. Never
// logs a token: neither the CI provider's nor the run's.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/ctis/v2"
	"github.com/openctemio/ctis/v2/importer"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/app/ingestqueue"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/idempotency"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// CIRunService is what the CI runner endpoints need.
type CIRunService interface {
	Exchange(ctx context.Context, in cirunapp.ExchangeInput) (*cirunapp.ExchangeOutput, error)
	Authenticate(ctx context.Context, token string) (*cirun.Run, error)
	AcceptUpload(ctx context.Context, run *cirun.Run, body []byte, export bool, pin *cirunapp.MappingPin) (*cirunapp.UploadReceipt, error)
	UploadStatus(ctx context.Context, run *cirun.Run, uploadID shared.ID, wait time.Duration) (*cirunapp.UploadReceipt, error)
	BaselineDiff(ctx context.Context, run *cirun.Run, fingerprints []string) (*cirunapp.BaselineDiffOutput, error)
	Evaluate(ctx context.Context, run *cirun.Run, in cirunapp.EvaluateInput) (*cirunapp.Verdict, error)
	PrecheckSignIn(ctx context.Context, tenantID, idToken string, hints cirun.Hints) func(context.Context) bool
}

// PrecheckSignIn is the check the exchange's rate limit asks for a sign-in
// over its budget (cirun.Service.PrecheckSignIn).
func (h *CIRunnerHandler) PrecheckSignIn(ctx context.Context, in middleware.CISignIn) func(context.Context) bool {
	return h.svc.PrecheckSignIn(ctx, in.TenantID, in.IDToken, cirun.Hints{CommitSHA: in.CommitSHA, Repository: in.Repository})
}

// CIRunnerHandler serves the pipeline side of CI runs.
type CIRunnerHandler struct {
	svc    CIRunService
	logger *logger.Logger
	// mappings resolves format=mapping:<name> (nil: refused).
	mappings ImportMappingResolver
	// secretKeys derives the job's secret hashing key (nil: none).
	secretKeys SecretKeys
	// idem is the durable Idempotency-Key store (nil: a request with a key
	// is refused, 503).
	idem idempotency.Store
}

// SetMappingResolver wires the organization's import mappings.
func (h *CIRunnerHandler) SetMappingResolver(m ImportMappingResolver) { h.mappings = m }

// SetIdempotencyStore wires the durable Idempotency-Key store of the
// upload endpoint.
func (h *CIRunnerHandler) SetIdempotencyStore(s idempotency.Store) { h.idem = s }

// NewCIRunnerHandler creates the handler.
func NewCIRunnerHandler(svc CIRunService, log *logger.Logger) *CIRunnerHandler {
	return &CIRunnerHandler{svc: svc, logger: log.With("handler", "ci_runner")}
}

type ciRunContextKey struct{}

// CIRunFromContext returns the run AuthenticateRun resolved.
func CIRunFromContext(ctx context.Context) *cirun.Run {
	run, _ := ctx.Value(ciRunContextKey{}).(*cirun.Run)
	return run
}

// maxExchangeBody bounds the exchange request (an OIDC token is a few KB).
const maxExchangeBody = 32 << 10

// CIExchangeRequest is a CI job's token exchange request.
type CIExchangeRequest struct {
	// TenantID is the organization whose trust configurations decide.
	TenantID string `json:"tenant_id"`
	// IDToken is the CI provider's OIDC token for the job.
	IDToken string `json:"id_token"`
	// RunID, optional, asks for a fresh token for a run this pipeline run
	// already holds (same repository, commit and pipeline run; not yet
	// evaluated).
	RunID string `json:"run_id,omitempty"`
	// CommitSHA, optional, is the job's commit. Used only when the
	// provider's token signs none (CircleCI; Bitbucket and Jenkins tokens
	// without a commit claim); the run then marks the commit unverified.
	CommitSHA string `json:"commit_sha,omitempty"`
	// Repository, optional, is the repository's name ("workspace/name"),
	// used only when the token signs no name (Bitbucket). It is bound to the
	// repository id the token signs.
	Repository string `json:"repository,omitempty"`
	// BaseRef, optional, is the pull request's target branch as the job sees
	// it. It is accepted and ignored: the gate's baseline comes from a signed
	// claim or the code host, never from the job.
	BaseRef string `json:"base_ref,omitempty"`
	// Aggregate, optional, joins the run every capability job of the same
	// pipeline run reports into (opening it for the first job); each job
	// gets its own token for it, and one final job asks for the verdict.
	Aggregate bool `json:"aggregate,omitempty"`
}

// CIExchangeResponse is a run and its upload token (shown once).
type CIExchangeResponse struct {
	RunID             string    `json:"run_id"`
	Token             string    `json:"token"`
	TokenType         string    `json:"token_type"`
	ExpiresAt         time.Time `json:"expires_at"`
	ExpiresIn         int       `json:"expires_in"`
	Repository        string    `json:"repository"`
	RepositoryAssetID string    `json:"repository_asset_id"`
	Branch            string    `json:"branch,omitempty"`
	CommitSHA         string    `json:"commit_sha,omitempty"`
	PullRequest       string    `json:"pull_request,omitempty"`
	DefaultBranch     string    `json:"default_branch,omitempty"`
	IsDefaultBranch   bool      `json:"is_default_branch"`
	// Aggregate: the token belongs to the aggregate run of the pipeline run.
	Aggregate bool `json:"aggregate"`
	// SecretKey (base64) is the key the job hashes each raw secret it finds
	// with (HMAC-SHA256), sent as the CTIS partial fingerprint secretHMAC/v1,
	// so a secret finding keeps its identity without the raw value leaving
	// the job. Derived per organization and repository.
	SecretKey string `json:"secret_key,omitempty"`
	// FailOnOutage: the repository's gate policy wants the job to fail when
	// the platform cannot be reached from here on, instead of passing with a
	// warning. Left out when it does not apply.
	FailOnOutage bool `json:"fail_on_outage,omitempty"`
}

// SecretKeys derives the per-repository key a CI job hashes secrets with.
type SecretKeys interface {
	ProducerKey(tenantID, assetID shared.ID) []byte
}

// SetSecretKeys makes the exchange hand out a secret hashing key (nil: none).
func (h *CIRunnerHandler) SetSecretKeys(k SecretKeys) { h.secretKeys = k }

// Exchange handles POST /api/v1/ci/oidc/exchange
// @Summary      Exchange a CI OIDC token for a run upload token
// @Description  A CI job (GitHub Actions, GitLab CI, Azure Pipelines, Bitbucket Pipelines, CircleCI, Jenkins with its OpenID Connect provider plugin) presents its OIDC token. When one of the organization's CI trust configurations admits it (issuer, audience, repository, ref, environment and event rules; fork pull requests refused by default), the platform creates a CI run on the repository asset and returns a run upload token that expires within 15 minutes. The same OIDC token exchanged again (a bounded number of times, while valid) gets a new token for the same run only. With aggregate true, the jobs of one pipeline run (same pipeline, provider run id, attempt and commit, from the verified token) share one run, each with its own token, and one final job evaluates it. Every refusal answers 401: a token that did not verify with one generic message (CI_TOKEN_NOT_TRUSTED); a verified token no trust configuration admitted with CI_TOKEN_NOT_TRUSTED and, when the issuer is self-managed, the rule that refused it and the token's own value that did not match (details.reasons; on a hosted issuer such as GitHub or gitlab.com the generic message only, since anyone can mint a verified token there); after admission with the reason (CI_TOKEN_<reason>).
// @Tags         CI
// @Accept       json
// @Produce      json
// @Param        body body CIExchangeRequest true "Tenant and OIDC token"
// @Success      201  {object}  CIExchangeResponse
// @Failure      400  {object}  apierror.Error
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error "RUNNER_OUTDATED: the runner reports a version below the minimum supported one"
// @Failure      429  {object}  apierror.Error
// @Failure      503  {object}  apierror.Error "CI_ISSUER_UNAVAILABLE: the provider's keys cannot be fetched now; for a self-managed issuer details.cause names the class (blocked_address, dns, tls, timeout, issuer_mismatch, discovery_invalid, http_status, key_not_found, unreachable), for a hosted issuer no class; retry (Retry-After)"
// @Router       /ci/oidc/exchange [post]
// runnerOutdatedMessage tells the job exactly which line to change: the
// openctemio/ci release to pin, in each form a pipeline uses it.
func runnerOutdatedMessage(err error) string {
	var oe *cirunapp.RunnerOutdatedError
	if !errors.As(err, &oe) || oe.Pin == "" {
		return "This CI runner is older than the oldest openctemio/ci release this platform accepts; pin the current openctemio/ci release"
	}
	have := oe.Version
	if have == "" {
		have = "an older release"
	}
	return fmt.Sprintf("This CI runner (openctem-ci %s) is older than %s, the oldest openctemio/ci release this platform accepts. "+
		"Change the pin to %[3]s: GitHub `uses: openctemio/ci/.github/workflows/scan.yml@%[3]s` (or `openctemio/ci@%[3]s`); "+
		"GitLab `- remote: https://raw.githubusercontent.com/openctemio/ci/%[3]s/gitlab/templates/all.yml`; "+
		"other CI systems `ghcr.io/openctemio/ci:%[3]s`.", have, oe.Min, oe.Pin)
}

// ciRefusalHelp points the job at the refusal list.
const ciRefusalHelp = "See https://github.com/openctemio/ci/blob/main/docs/troubleshooting.md"

// ciRunTokenRefusedMessage answers every run-token failure alike (unknown,
// expired, another run's) and says how a long job gets a fresh one: a run
// token lives cirun.TokenTTL, and the job's own OIDC token exchanged again
// for the same run (reexchange.go) returns a new one.
const ciRunTokenRefusedMessage = "Invalid or expired CI run token. A run token lives 15 minutes: when a scan runs " +
	"longer, exchange the same job's OIDC token again (POST /api/v1/ci/oidc/exchange with the same id_token and the " +
	"run_id) for a fresh run token, then retry the upload. " + ciRefusalHelp

// ciIssuerUnavailableMessage answers a 503 on a hosted issuer: no class.
const ciIssuerUnavailableMessage = "The CI provider's signing keys cannot be fetched right now; retry in 30 seconds. " +
	"An administrator of the organization sees the cause under CI/CD."

// ciNotTrustedMessage answers every refusal before a trust configuration
// admitted the token. It lists what to check without saying which check
// failed: a token from anyone on a shared issuer reaches this point, and the
// organization's configuration is not theirs to learn. An administrator
// sees the exact reason in the audit log.
const ciNotTrustedMessage = "The CI token was not accepted. Check OPENCTEM_TENANT_ID, the token's audience " +
	"(openctem:tenant:<that id>) and that a connection under CI/CD admits this repository and branch. " +
	"An administrator sees the reason there. " + ciRefusalHelp

// ciRefusedText is the text of a refusal a job is told the reason of.
func ciRefusedText(reason string) string {
	return "The CI token was not accepted: " + reason + " " + ciRefusalHelp
}

func (h *CIRunnerHandler) Exchange(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxExchangeBody)
	var req CIExchangeRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.IDToken == "" || req.TenantID == "" {
		apierror.BadRequest("tenant_id and id_token are required").WriteJSON(w)
		return
	}
	out, err := h.svc.Exchange(r.Context(), cirunapp.ExchangeInput{TenantID: req.TenantID, IDToken: req.IDToken,
		RunID: req.RunID, Aggregate: req.Aggregate, Hints: cirun.Hints{CommitSHA: req.CommitSHA, Repository: req.Repository, BaseRef: req.BaseRef},
		ClientIP: getClientIP(r), UserAgent: r.UserAgent()})
	if err != nil {
		var refused *cirunapp.RefusedError
		if errors.As(err, &refused) {
			// The token was admitted by the organization's trust
			// configuration: the job is told why it was refused.
			e := apierror.New(http.StatusUnauthorized, apierror.Code("CI_TOKEN_"+strings.ToUpper(refused.Code)),
				ciRefusedText(refused.Message))
			switch {
			case refused.RunID != "":
				e = e.WithDetails(map[string]string{"run_id": refused.RunID})
			case len(refused.Reasons) > 0:
				e = e.WithDetails(map[string]any{"reasons": refused.Reasons})
			}
			e.WriteJSON(w)
			return
		}
		if errors.Is(err, cirunapp.ErrExchangeRefused) {
			apierror.New(http.StatusUnauthorized, "CI_TOKEN_NOT_TRUSTED", ciNotTrustedMessage).WriteJSON(w)
			return
		}
		if errors.Is(err, cirunapp.ErrIssuerUnavailable) {
			// Nothing was claimed: the same token may be retried. The job
			// learns the class of the failure, never an address.
			// On a hosted issuer the caller may be anyone: the class is
			// withheld (the administrator's record keeps it).
			cause := cirunapp.IssuerCauseUnreachable
			var iu *cirunapp.IssuerUnavailableError
			if errors.As(err, &iu) {
				cause = iu.Cause
			}
			w.Header().Set("Retry-After", "30")
			if iu != nil && iu.Withheld {
				apierror.New(http.StatusServiceUnavailable, "CI_ISSUER_UNAVAILABLE", ciIssuerUnavailableMessage).WriteJSON(w)
				return
			}
			apierror.New(http.StatusServiceUnavailable, "CI_ISSUER_UNAVAILABLE", cirunapp.IssuerUnavailableMessage(cause)).
				WithDetails(map[string]string{"cause": cause}).WriteJSON(w)
			return
		}
		if errors.Is(err, tenantdom.ErrOrganizationSuspended) {
			middleware.WriteOrganizationSuspended(w)
			return
		}
		if errors.Is(err, cirunapp.ErrRunnerOutdated) {
			apierror.New(http.StatusForbidden, "RUNNER_OUTDATED", runnerOutdatedMessage(err)).WriteJSON(w)
			return
		}
		h.logger.Error("ci token exchange failed", "error", logger.SanitizeError(err))
		apierror.InternalServerError("token exchange failed").WriteJSON(w)
		return
	}
	run := out.Run
	resp := CIExchangeResponse{RunID: run.ID.String(), Token: out.Token, TokenType: "Bearer", ExpiresAt: out.ExpiresAt,
		ExpiresIn: int(time.Until(out.ExpiresAt).Seconds()), Repository: run.Repository,
		RepositoryAssetID: run.RepositoryAssetID.String(), Branch: run.Branch, CommitSHA: run.CommitSHA,
		PullRequest: run.PullRequest, DefaultBranch: run.DefaultBranch, IsDefaultBranch: run.IsDefaultBranch,
		Aggregate: run.Aggregate, FailOnOutage: out.FailOnOutage}
	if h.secretKeys != nil {
		if k := h.secretKeys.ProducerKey(run.TenantID, run.RepositoryAssetID); len(k) > 0 {
			resp.SecretKey = base64.StdEncoding.EncodeToString(k)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

// AuthenticateRun authenticates a run upload token (Authorization: Bearer
// octci_...) and requires the {id} path parameter to be that run. Any
// failure is the same 401; a token for another run is a 404.
func (h *CIRunnerHandler) AuthenticateRun(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		token, ok := strings.CutPrefix(auth, "Bearer ")
		if !ok || !cirun.LooksLikeToken(token) {
			apierror.Unauthorized("A CI run token is required").WriteJSON(w)
			return
		}
		run, err := h.svc.Authenticate(r.Context(), token)
		if errors.Is(err, tenantdom.ErrOrganizationSuspended) {
			middleware.WriteOrganizationSuspended(w)
			return
		}
		if err != nil {
			if !errors.Is(err, shared.ErrNotFound) {
				h.logger.Error("ci run token lookup failed", "error", logger.SanitizeError(err))
			}
			apierror.Unauthorized(ciRunTokenRefusedMessage).WriteJSON(w)
			return
		}
		if id := r.PathValue("id"); id != "" && id != run.ID.String() {
			apierror.NotFound("CI run").WriteJSON(w)
			return
		}
		// A valid run token does not use up the per-address limit, which is
		// for token guessing; the run has its own.
		middleware.GiveBackSlot(r.Context())
		ctx := context.WithValue(r.Context(), ciRunContextKey{}, run)
		// The tenant-keyed rate limiters and concurrency caps read it.
		ctx = context.WithValue(ctx, middleware.TenantIDKey, run.TenantID.String())
		ctx = scangov.WithOrigin(ctx, scangov.OriginCI)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// UploadResults handles POST /api/v1/ci/runs/{id}/results
// @Summary      Upload a CI run's results
// @Description  A CTIS 2.0 document from the run (the body is the document itself; a {"report": ...} envelope or a CTIS 1.x document is 400), or a file a tool wrote in a format the importers read (SARIF, an SBOM, OSV results, ...; detected from the content, a ZIP of them too). The upload is stored and applied by the ingest worker: the answer is 202 with the upload id and its Location, as soon as the upload is stored. A CTIS report is checked first: it may name only the run's repository (else 400 REPORT_OUT_OF_SCOPE). A tool export is converted when it is applied; its findings on any other asset are dropped and counted. The branch, commit and pull request come from the verified OIDC token, not from the report. GET the Location (with ?wait=10 to wait) for the counts and, for a CTIS report, known: the report's results that carry a decision the gate honors, by index (at most 10,000, lowest first; known_total counts them all). The same body uploaded to the run again is the same upload (Idempotent-Replayed: true). The verdict waits for the run's uploads and fails a run whose upload could not be applied.
// @Tags         CI
// @Accept       json
// @Produce      json
// @Param        id   path string true "Run ID"
// @Param        body body ctis.Report true "CTIS 2.0 document: the body itself, without an envelope"
// @Param        format query string false "mapping:<name>[@<version>]: convert the file through the organization's import mapping (always partial coverage). The version is pinned when the upload is accepted; if that version is gone when the upload is applied, it fails with mapping_unavailable"
// @Param        Idempotency-Key header string false "Retry key: the same key and body replays the first answer (stored 24 hours); the same key with another body is 422"
// @Success      202  {object}  CIUploadAccepted
// @Failure      400  {object}  apierror.Error
// @Failure      401  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Failure      422  {object}  apierror.Error
// @Failure      503  {object}  apierror.Error
// @Security     CIRunToken
// @Router       /ci/runs/{id}/results [post]
func (h *CIRunnerHandler) UploadResults(w http.ResponseWriter, r *http.Request) {
	run := CIRunFromContext(r.Context())
	if run == nil {
		apierror.Unauthorized("A CI run token is required").WriteJSON(w)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			apierror.New(http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", ciUploadTooLarge).WriteJSON(w)
			return
		}
		apierror.BadRequest("Failed to read request body").WriteJSON(w)
		return
	}
	// format=mapping:<name>[@<version>]: the file goes through the
	// organization's import mapping (always partial coverage). The
	// organization is the run's, from its token; the version is pinned here
	// and the worker applies exactly that version.
	var pin *cirunapp.MappingPin
	if f := strings.TrimSpace(r.URL.Query().Get("format")); f != "" {
		mp, ok, apiErr := resolveMappingFormat(r.Context(), h.mappings, run.TenantID, f)
		if !ok {
			apierror.BadRequest("format takes mapping:<name>[@<version>]; other formats are detected from the content").WriteJSON(w)
			return
		}
		if apiErr != nil {
			apiErr.WriteJSON(w)
			return
		}
		pin = &cirunapp.MappingPin{ID: mp.Mapping.ID.String(), Format: mp.Format()}
	}
	// The same body through another mapping (or version) is another upload.
	keyed := body
	if pin != nil {
		keyed = append(append([]byte(nil), body...), "\x00"+pin.ID+"\x00"+pin.Format...)
	}
	sum := sha256.Sum256(keyed)
	digest := hex.EncodeToString(sum[:])
	claim, handled := h.claimUploadKey(w, r, run, digest)
	if handled {
		return
	}
	completed := false
	if claim != nil {
		defer func() {
			if !completed {
				if err := h.idem.Release(context.WithoutCancel(r.Context()), claim); err != nil {
					h.logger.Warn("ci upload: release idempotency key", "error", logger.SanitizeError(err))
				}
			}
		}()
	}
	rec, err := h.svc.AcceptUpload(r.Context(), run, body, isToolExport(body, r.Header.Get("Content-Type")), pin)
	if err != nil {
		if errors.Is(err, cirunapp.ErrReportUpgrade) {
			apierror.BadRequest("Not a CTIS 2.0 document: send the CTIS 2.0 document itself, without a {\"report\"} envelope (upgrade the CI integration)").WriteJSON(w)
			return
		}
		if errors.Is(err, cirunapp.ErrInvalidReport) {
			apierror.BadRequest(ciInvalidReport).WriteJSON(w)
			return
		}
		if writeBackpressure(w, err) {
			return
		}
		switch {
		case errors.Is(err, cirun.ErrRunEvaluated):
			apierror.Conflict(ciRunEvaluated).WriteJSON(w)
			return
		case errors.Is(err, cirun.ErrRunReportCap):
			apierror.Conflict(ciRunReportCap).WriteJSON(w)
			return
		}
		h.writeErr(w, "upload CI results", err)
		return
	}
	location := "/api/v1/ci/runs/" + run.ID.String() + "/results/" + rec.UploadID.String()
	resp, err := json.Marshal(newUploadAccepted(rec, location))
	if err != nil {
		apierror.InternalServerError("upload CI results failed").WriteJSON(w)
		return
	}
	if claim != nil {
		uid := rec.UploadID
		if err := h.idem.Complete(context.WithoutCancel(r.Context()), claim, digest, http.StatusAccepted, resp, &uid); err != nil {
			// Stored: the key stays pending until it expires, so a retry
			// meanwhile is refused (409) rather than accepted twice.
			h.logger.Error("ci upload: store idempotent answer", "error", logger.SanitizeError(err))
		}
		completed = true
	}
	w.Header().Set("Location", location)
	w.Header().Set("Content-Type", "application/json")
	if rec.Replayed {
		w.Header().Set("Idempotent-Replayed", "true")
	}
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write(resp)
}

// CIUploadAccepted is the answer to a stored upload.
type CIUploadAccepted struct {
	// UploadID names the upload; Location reads its state.
	UploadID string `json:"upload_id"`
	// Status: queued, processing, applied or failed.
	Status   string `json:"status"`
	Location string `json:"location"`
}

func newUploadAccepted(rec *cirunapp.UploadReceipt, location string) CIUploadAccepted {
	return CIUploadAccepted{UploadID: rec.UploadID.String(), Status: string(rec.Status), Location: location}
}

// CIUploadStatus is the state of one upload of a run. Once it is applied it
// carries what the upload did (the counts, the decided results for a CTIS
// report, the files of a tool export).
type CIUploadStatus struct {
	UploadID string `json:"upload_id"`
	// Status: queued, processing, applied or failed.
	Status string `json:"status"`
	// ErrorCode says why a failed upload was not applied (a fixed code:
	// unreadable, not_storable, too_large, report_out_of_scope, run_evaluated,
	// apply_failed, ...).
	ErrorCode string `json:"error_code,omitempty"`
	*cirunapp.UploadResult
}

// UploadStatus handles GET /api/v1/ci/runs/{id}/results/{report_id}
// @Summary      State of a CI run's upload
// @Description  queued, processing, applied (with the counts, and for a CTIS report the results that carry a decision the gate honors, by index) or failed (with a fixed error code). wait=N (seconds, at most 10) waits for the upload to finish before answering. An upload of another run is 404.
// @Tags         CI
// @Produce      json
// @Param        id         path  string true  "Run ID"
// @Param        report_id  path  string true  "Upload ID (upload_id of the upload answer)"
// @Param        wait       query int    false "Seconds to wait for the upload to finish (at most 10)"
// @Success      200  {object}  CIUploadStatus
// @Failure      401  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     CIRunToken
// @Router       /ci/runs/{id}/results/{report_id} [get]
func (h *CIRunnerHandler) UploadStatus(w http.ResponseWriter, r *http.Request) {
	run := CIRunFromContext(r.Context())
	if run == nil {
		apierror.Unauthorized("A CI run token is required").WriteJSON(w)
		return
	}
	uid, err := shared.IDFromString(r.PathValue("report_id"))
	if err != nil {
		apierror.NotFound("CI upload").WriteJSON(w)
		return
	}
	rec, err := h.svc.UploadStatus(r.Context(), run, uid, ingestqueue.ClampWait(r.URL.Query().Get("wait")))
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			apierror.NotFound("CI upload").WriteJSON(w)
			return
		}
		h.writeErr(w, "read CI upload", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(CIUploadStatus{UploadID: rec.UploadID.String(), Status: string(rec.Status),
		ErrorCode: rec.ErrorCode, UploadResult: cirunapp.JobUpload(run, rec.Result)})
}

// claimUploadKey claims the request's Idempotency-Key in the durable store
// (tenant + run + route + key). handled is true when the answer was written:
// a bad key (400), the store down (503, fail closed), a key in flight (409),
// reused with another body (422), or a replay of the stored answer.
func (h *CIRunnerHandler) claimUploadKey(w http.ResponseWriter, r *http.Request, run *cirun.Run, digest string) (*idempotency.Claim, bool) {
	key := r.Header.Get(idempotency.Header)
	if key == "" {
		return nil, false
	}
	scope, err := idempotency.NewScope(run.TenantID, "run:"+run.ID.String(), ciUploadRoute, key)
	if err != nil {
		apierror.BadRequest(err.Error()).WriteJSON(w)
		return nil, true
	}
	if h.idem == nil {
		h.logger.Error("ci upload: Idempotency-Key sent but no key store is wired")
		storeUnavailable(w)
		return nil, true
	}
	c, existing, err := h.idem.Claim(r.Context(), scope, time.Minute)
	if err != nil {
		h.logger.Error("ci upload: idempotency store", "error", logger.SanitizeError(err))
		storeUnavailable(w)
		return nil, true
	}
	if existing == nil {
		return c, false
	}
	switch {
	case existing.State != idempotency.StateDone:
		writeIdempotencyRefusal(w, true)
	case existing.RequestSHA256 != digest:
		writeIdempotencyRefusal(w, false)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Idempotent-Replayed", "true")
		if existing.ReceiptID != nil {
			w.Header().Set("Location", "/api/v1/ci/runs/"+run.ID.String()+"/results/"+existing.ReceiptID.String())
		}
		w.WriteHeader(existing.Status)
		_, _ = w.Write(existing.Response)
	}
	return nil, true
}

// ciUploadRoute is the route a CI upload key is scoped to.
const ciUploadRoute = "POST /ci/runs/{id}/results"

// CIBaselineDiffRequest lists finding fingerprints to compare.
type CIBaselineDiffRequest struct {
	Fingerprints []string `json:"fingerprints"`
}

// BaselineDiff handles POST /api/v1/ci/runs/{id}/baseline-diff
// @Summary      Compare a CI run's fingerprints with the default branch
// @Description  Splits fingerprints into new and already open on the repository's default branch, for inline comments on new findings. The repository and branch are the run's.
// @Tags         CI
// @Accept       json
// @Produce      json
// @Param        id   path string true "Run ID"
// @Param        body body CIBaselineDiffRequest true "Fingerprints"
// @Success      200  {object}  cirunapp.BaselineDiffOutput
// @Failure      400  {object}  apierror.Error
// @Failure      401  {object}  apierror.Error
// @Security     CIRunToken
// @Router       /ci/runs/{id}/baseline-diff [post]
func (h *CIRunnerHandler) BaselineDiff(w http.ResponseWriter, r *http.Request) {
	run := CIRunFromContext(r.Context())
	if run == nil {
		apierror.Unauthorized("A CI run token is required").WriteJSON(w)
		return
	}
	limitBody(w, r)
	var req CIBaselineDiffRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	out, err := h.svc.BaselineDiff(r.Context(), run, req.Fingerprints)
	if err != nil {
		h.writeErr(w, "baseline diff", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// CIEvaluateRequest is what the runner reports about its own run.
type CIEvaluateRequest struct {
	// ScanFailures counts scanners that failed to run or whose output could
	// not be parsed. Any failure fails the gate.
	ScanFailures int `json:"scan_failures"`
	// RepoPolicy is the gate part of the repository's .openctem.yml. It can
	// only tighten the central policy; its exceptions become pending
	// suppression requests (default-branch runs only). An invalid file is
	// refused (400).
	RepoPolicy *cirun.RepoPolicy `json:"repo_policy,omitempty"`
	// Capabilities is each capability's state as the job saw it
	// (uploaded, partial, failed, not_uploaded, missing) with a fixed
	// reason word. Any state but uploaded fails the gate, whatever
	// ScanFailures says. At most 64 are read.
	Capabilities []cirun.CapabilityState `json:"capabilities,omitempty"`
}

// Evaluate handles POST /api/v1/ci/runs/{id}/evaluate
// @Summary      Gate verdict for a CI run
// @Description  Judges the run's findings against the gate policy (repository, else business unit, else organization, else the built-in default): severity threshold, KEV, EPSS, new findings only compared with the default branch by default. Accepted risk, false positives and suppressions are honored; a committed secret always fails; a scan failure fails. An active break-glass for the commit lets a failing run pass (audited). Returns pass or fail with reasons and links.
// @Tags         CI
// @Accept       json
// @Produce      json
// @Param        id   path string true "Run ID"
// @Param        body body CIEvaluateRequest false "Runner status"
// @Success      200  {object}  cirunapp.Verdict
// @Failure      401  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     CIRunToken
// @Router       /ci/runs/{id}/evaluate [post]
func (h *CIRunnerHandler) Evaluate(w http.ResponseWriter, r *http.Request) {
	run := CIRunFromContext(r.Context())
	if run == nil {
		apierror.Unauthorized("A CI run token is required").WriteJSON(w)
		return
	}
	limitBody(w, r)
	var req CIEvaluateRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			apierror.BadRequest("Invalid request body").WriteJSON(w)
			return
		}
	}
	v, err := h.svc.Evaluate(r.Context(), run, cirunapp.EvaluateInput{ScanFailures: req.ScanFailures, RepoPolicy: req.RepoPolicy,
		Capabilities: req.Capabilities, ClientIP: getClientIP(r), UserAgent: r.UserAgent()})
	if err != nil {
		h.writeErr(w, "evaluate CI run", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// The job prints the verdict into its log.
	_ = json.NewEncoder(w).Encode(cirunapp.JobVerdict(run, v))
}

// Refusals of a CI upload: what is wrong and what the job should change.
const (
	ciUploadTooLarge = "The upload is larger than the limit (50 MB as sent, 100 MB once a gzip or zstd body is decompressed). " +
		"Upload each scanner's results separately, or send the body compressed (Content-Encoding: gzip)."
	ciInvalidReport = "The body is neither a valid CTIS 2.0 report nor a tool output file the platform reads " +
		"(SARIF 2.1.0, trivy, semgrep, grype, an SBOM, ... or a ZIP of them). Send the file the scanner wrote, unchanged and complete; " +
		"a CTIS report must match the CTIS 2.0 schema (fields outside it are refused) and stay within the item limits."
	ciReportOutOfScope = "A CI run may report only on its own repository. A CTIS report may name only the run's repository " +
		"(and the container image it built): remove the other assets, or upload the tool's own output file instead, " +
		"whose findings on other assets are dropped and counted."
	ciRunEvaluated = "This CI run already has its verdict, so a later upload is not applied. Upload every scanner's results " +
		"before the job that asks for the verdict (on GitLab, keep the gate job in the .post stage), or rerun the pipeline."
	ciRunReportCap = "This CI run already has the most reports it accepts. Send a scanner's files in one upload " +
		"(a directory or a ZIP is one upload) instead of one upload per file."
)

func (h *CIRunnerHandler) writeErr(w http.ResponseWriter, what string, err error) {
	var de *shared.DomainError
	switch {
	case errors.Is(err, cirunapp.ErrReportOutOfScope):
		apierror.New(http.StatusBadRequest, "REPORT_OUT_OF_SCOPE", ciReportOutOfScope).WriteJSON(w)
	case errors.As(err, &de) && de.Code == ingest.CodePayloadTooLarge:
		apierror.New(http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", de.Message).WriteJSON(w)
	case errors.Is(err, cirunapp.ErrUploadsPending):
		// The verdict waits for the run's uploads; the runner asks again.
		w.Header().Set("Retry-After", strconv.Itoa(middleware.SpreadSeconds(3, 7)))
		apierror.New(http.StatusServiceUnavailable, "INGEST_PENDING",
			"The run's uploads are still being applied; ask for the verdict again shortly.").WriteJSON(w)
	case errors.Is(err, cirunapp.ErrUploadsUnavailable), errors.Is(err, ingestqueue.ErrUnavailable):
		w.Header().Set("Retry-After", "30")
		apierror.ServiceUnavailable("CI uploads are not available right now").WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest("Invalid request: " + sanitizeLogField(err.Error())).WriteJSON(w)
	case errors.Is(err, shared.ErrConflict):
		apierror.Conflict(sanitizeLogField(err.Error())).WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("CI run").WriteJSON(w)
	default:
		h.logger.Error(what+" failed", "error", logger.SanitizeError(err))
		apierror.InternalServerError(what + " failed").WriteJSON(w)
	}
}

// isToolExport reports whether a run's upload is a file a tool wrote rather
// than a CTIS report: an archive, or a format the importers detect. A JSON
// document that is a CTIS report (it has "version") stays on the CTIS path
// even when a detector would also accept it; so does a 1.x {"report": ...}
// envelope, which the CTIS path refuses with a 400 naming the upgrade.
func isToolExport(body []byte, contentType string) bool {
	switch mt, _, _ := mime.ParseMediaType(contentType); mt {
	case "application/sarif+json":
		return true
	case ctis.MediaType:
		// The CTIS media type names a CTIS document, never a tool export.
		return false
	}
	head := body
	if len(head) > importer.SniffLen {
		head = head[:importer.SniffLen]
	}
	if importer.IsZip(head) {
		return true
	}
	if _, ok := importer.Detect(head); !ok {
		return false
	}
	// A CTIS report has a version and a
	// metadata object; tool formats that also have a "version" (SARIF,
	// semgrep, trivy) have no metadata object, or carry SARIF runs.
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) == nil {
		if _, ok := top["report"]; ok {
			return false
		}
		_, version := top["version"]
		md, metadata := top["metadata"]
		_, runs := top["runs"]
		if version && metadata && !runs && len(bytes.TrimSpace(md)) > 0 && bytes.TrimSpace(md)[0] == '{' {
			return false
		}
	}
	return true
}
