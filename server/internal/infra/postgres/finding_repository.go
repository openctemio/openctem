package postgres

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/campaignaccess"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

const maxJSONSize = 64 * 1024 * 1024 // 64MB upper bound for marshaled JSON fields

// FindingRepository implements vulnerability.FindingRepository using PostgreSQL.
type FindingRepository struct {
	db *DB
	limitChecks
	// afterEnrichLoad, when set (tests only), runs before each enrichment
	// attempt locks and reads its rows, to stand in for a concurrent writer.
	afterEnrichLoad func(attempt int)
	// storedSinceStats counts new findings since the statistics were last
	// looked at (growing_stats.go).
	storedSinceStats atomic.Int64
}

// NewFindingRepository creates a new FindingRepository.
func NewFindingRepository(db *DB) *FindingRepository {
	return &FindingRepository{db: db}
}

// marshalFindingSARIFFields marshals SARIF JSONB fields for a finding.
func marshalFindingSARIFFields(finding *vulnerability.Finding) (partialFingerprints, relatedLocations, stacks, attachments []byte, err error) {
	partialFingerprints, err = json.Marshal(finding.PartialFingerprints())
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to marshal partial_fingerprints: %w", err)
	}
	if len(partialFingerprints) > maxJSONSize {
		return nil, nil, nil, nil, fmt.Errorf("partial_fingerprints JSON too large")
	}
	relatedLocations, err = json.Marshal(finding.RelatedLocations())
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to marshal related_locations: %w", err)
	}
	if len(relatedLocations) > maxJSONSize {
		return nil, nil, nil, nil, fmt.Errorf("related_locations JSON too large")
	}
	stacks, err = json.Marshal(finding.Stacks())
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to marshal stacks: %w", err)
	}
	if len(stacks) > maxJSONSize {
		return nil, nil, nil, nil, fmt.Errorf("stacks JSON too large")
	}
	attachments, err = json.Marshal(finding.Attachments())
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to marshal attachments: %w", err)
	}
	if len(attachments) > maxJSONSize {
		return nil, nil, nil, nil, fmt.Errorf("attachments JSON too large")
	}
	return partialFingerprints, relatedLocations, stacks, attachments, nil
}

// withoutRequestResponses returns metadata without the request_responses key.
// Recorded request/responses live only in the evidence service (masked,
// secrets encrypted); a finding write that still carries them (an edit loaded
// before the legacy move, an old replica during a rolling deploy) must never
// put them back in clear. The input map is not modified.
func withoutRequestResponses(m map[string]any) map[string]any {
	if _, ok := m[evidenceRequestResponsesKey]; !ok {
		return m
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if k != evidenceRequestResponsesKey {
			out[k] = v
		}
	}
	return out
}

// evidenceRequestResponsesKey is the metadata key that held recorded
// request/responses before they moved to the evidence service.
const evidenceRequestResponsesKey = "request_responses"

// nullPriorityClass converts a *PriorityClass to sql.NullString.
// nil is treated as NULL.
func nullPriorityClass(pc *vulnerability.PriorityClass) sql.NullString {
	if pc == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: string(*pc), Valid: true}
}

// marshalRemediation marshals the FindingRemediation value object to JSONB.
// Returns nil interface{} if remediation is nil or empty (proper SQL NULL for JSONB).
func marshalRemediation(r *vulnerability.FindingRemediation) interface{} {
	if r == nil || r.IsEmpty() {
		return nil // Return nil interface{} for proper SQL NULL handling
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil
	}
	if len(data) > maxJSONSize {
		return nil
	}
	return data // Return []byte for valid JSONB
}

// getRecommendationFromRemediation extracts recommendation string from remediation JSONB.
func getRecommendationFromRemediation(r *vulnerability.FindingRemediation) string {
	if r == nil {
		return ""
	}
	return r.Recommendation
}

// Create persists a new finding.
func (r *FindingRepository) Create(ctx context.Context, finding *vulnerability.Finding) error {
	// Read-only AI assistance never writes (docs/architecture/ai-analysis.md).
	if err := aianalysis.RefuseAssist(ctx); err != nil {
		return err
	}
	// Merge sourceMetadata INTO metadata for persistence, mirroring Update().
	// The pentest module stores its fields (steps_to_reproduce, poc_code,
	// business_impact, owasp_category, mitre_technique_id, cvss_version, etc.)
	// in sourceMetadata, but the DB has a single `metadata` JSONB column. Without
	// this merge, all pentest source_metadata is silently dropped on create and
	// only reappears after the first edit. No-op for scanner findings, which do
	// not populate sourceMetadata.
	mergedMeta := finding.Metadata()
	if mergedMeta == nil {
		mergedMeta = make(map[string]any)
	}
	if sm := finding.SourceMetadata(); sm != nil {
		for k, v := range sm {
			mergedMeta[k] = v
		}
	}
	metadata, err := json.Marshal(withoutRequestResponses(mergedMeta))
	if err != nil {
		return fmt.Errorf("failed to marshal metadata: %w", err)
	}
	if err := r.checkLimit(ctx, finding.TenantID(), limits.Findings, 1); err != nil {
		return err
	}
	if err := derivePractices(ctx, r.db, []*vulnerability.Finding{finding}); err != nil {
		return err
	}

	args, err := findingCreateArgs(finding, metadata)
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, findingCreateSQL, args...)

	if err != nil {
		if isBountyReportViolation(err) {
			return vulnerability.ErrBountyReportExists
		}
		if isUniqueViolation(err) {
			return vulnerability.FindingAlreadyExistsError(finding.Fingerprint())
		}
		return fmt.Errorf("failed to create finding: %w", err)
	}
	r.noteTextCheck(ctx, finding, metadata)

	return nil
}

// CreateInTx persists a new finding within an existing transaction.
func (r *FindingRepository) CreateInTx(ctx context.Context, tx *sql.Tx, finding *vulnerability.Finding) error {
	// Read-only AI assistance never writes (docs/architecture/ai-analysis.md).
	if err := aianalysis.RefuseAssist(ctx); err != nil {
		return err
	}
	if err := r.checkLimit(ctx, finding.TenantID(), limits.Findings, 1); err != nil {
		return err
	}
	metadata, err := json.Marshal(withoutRequestResponses(finding.Metadata()))
	if err != nil {
		return fmt.Errorf("failed to marshal metadata: %w", err)
	}

	if err := derivePractices(ctx, tx, []*vulnerability.Finding{finding}); err != nil {
		return err
	}
	args, err := findingCreateArgs(finding, metadata)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, findingCreateSQL, args...)

	if err != nil {
		if isBountyReportViolation(err) {
			return vulnerability.ErrBountyReportExists
		}
		if isUniqueViolation(err) {
			return vulnerability.FindingAlreadyExistsError(finding.Fingerprint())
		}
		return fmt.Errorf("failed to create finding in tx: %w", err)
	}

	return nil
}

// findingCreateSQL is the single-row INSERT of Create and CreateInTx.
var findingCreateSQL = `
		INSERT INTO findings (
			id, tenant_id, vulnerability_id, asset_id, branch_id, component_id, source,
			tool_name, tool_id, tool_version, rule_id, file_path, start_line, end_line,
			start_column, end_column, snippet, context_snippet, context_start_line,
			title, description, message, severity, status,
			resolution, resolved_at, resolved_by, scan_id, fingerprint,
			sensor_id, metadata, created_at, updated_at,
			first_detected_branch, first_detected_commit, last_seen_branch, last_seen_commit,
			confidence, impact, likelihood, vulnerability_class, subcategory,
			baseline_state, kind, rank, occurrence_count, correlation_id,
			partial_fingerprints, related_locations, stacks, attachments, work_item_uris, hosted_viewer_uri,
			exposure_vector, is_network_accessible, is_internet_accessible, attack_prerequisites,
			epss_score, epss_percentile, is_in_kev, kev_due_date,
			priority_class, priority_class_reason, priority_class_override, priority_class_overridden_by, priority_class_overridden_at,
			is_reachable, reachable_from_count,
			remediation_type, estimated_fix_time, fix_complexity, remedy_available,
			data_exposure_risk, reputational_impact, compliance_impact,
			asvs_section, asvs_control_id, asvs_control_url, asvs_level,
			remediation, pentest_campaign_id, created_by,
			cvss_score, cvss_vector, cve_id, cwe_ids, owasp_ids,
			ingest_channel,
			sla_deadline, sla_status, tags, rule_name,
			fingerprint_version, identity_key,
			` + findingTypeColumnsSQL + `,
			` + findingNetworkColumnsSQL + `,
			` + findingScannerColumnsSQL + `,
			` + findingIdentityColumnsSQL + `,
			` + findingSLAKEVColumnsSQL + `,
			` + findingObservedColumnsSQL + `,
			` + findingPracticeColumnsSQL + `,
			` + findingVerificationColumnsSQL + `,
			` + findingExploitFeedColumnsSQL + `,
			assigned_to, assigned_at, assigned_by
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34,
			$35, $36, $37, $38, $39, $40, $41, $42, $43, $44, $45, $46, $47, $48, $49, $50,
			$51, $52, $53, $54, $55, $56, $57, $58, $59, $60, $61, $62, $63, $64, $65, $66, $67, $68, $69, $70, $71,
			$72, $73, $74, $75, $76, $77, $78, $79, $80, $81, $82,
			$83, $84, $85, $86, $87, $88,
			$89, $90, $91, $92, $93, $94` + findingTypePlaceholders(95) +
	findingNetworkPlaceholders(95+findingTypeColumnCount) +
	findingScannerPlaceholders(95+findingTypeColumnCount+findingNetworkColumnCount) +
	findingIdentityPlaceholders(95+findingTypeColumnCount+findingNetworkColumnCount+findingScannerColumnCount) +
	findingSLAKEVPlaceholders(95+findingTypeColumnCount+findingNetworkColumnCount+findingScannerColumnCount+findingIdentityColumnCount) +
	findingObservedPlaceholders(95+findingTypeColumnCount+findingNetworkColumnCount+findingScannerColumnCount+findingIdentityColumnCount+findingSLAKEVColumnCount) +
	findingPracticePlaceholders(95+findingTypeColumnCount+findingNetworkColumnCount+findingScannerColumnCount+findingIdentityColumnCount+findingSLAKEVColumnCount+findingObservedColumnCount) +
	findingVerificationPlaceholders(95+findingTypeColumnCount+findingNetworkColumnCount+findingScannerColumnCount+findingIdentityColumnCount+findingSLAKEVColumnCount+findingObservedColumnCount+findingPracticeColumnCount) +
	findingExploitFeedPlaceholders(95+findingTypeColumnCount+findingNetworkColumnCount+findingScannerColumnCount+findingIdentityColumnCount+findingSLAKEVColumnCount+findingObservedColumnCount+findingPracticeColumnCount+findingVerificationColumnCount) +
	findingAssignmentPlaceholders(95+findingTypeColumnCount+findingNetworkColumnCount+findingScannerColumnCount+findingIdentityColumnCount+findingSLAKEVColumnCount+findingObservedColumnCount+findingPracticeColumnCount+findingVerificationColumnCount+findingExploitFeedColumnCount) + `)
	`

// findingAssignmentPlaceholders are the values of assigned_to, assigned_at and
// assigned_by.
func findingAssignmentPlaceholders(first int) string {
	return ", " + placeholder(first) + ", " + placeholder(first+1) + ", " + placeholder(first+2)
}

// findingCreateArgs is the argument list for findingCreateSQL. metadata is
// passed in because Create merges the source metadata into it.
func findingCreateArgs(finding *vulnerability.Finding, metadata []byte) ([]any, error) {
	partialFingerprints, relatedLocations, stacks, attachments, err := marshalFindingSARIFFields(finding)
	if err != nil {
		return nil, err
	}
	remediationJSON := marshalRemediation(finding.Remediation())

	args := []any{
		finding.ID().String(),
		finding.TenantID().String(),
		nullID(finding.VulnerabilityID()),
		nullIDValue(finding.AssetID()), // pentest findings may have no asset
		nullID(finding.BranchID()),
		nullID(finding.ComponentID()),
		finding.Source().String(),
		finding.ToolName(),
		nullID(finding.ToolID()),
		nullString(finding.ToolVersion()),
		nullString(finding.RuleID()),
		nullString(finding.FilePath()),
		finding.StartLine(),
		finding.EndLine(),
		finding.StartColumn(),
		finding.EndColumn(),
		nullString(finding.Snippet()),
		nullString(finding.ContextSnippet()),
		nullInt(finding.ContextStartLine()),
		nullString(finding.Title()),
		nullString(finding.Description()),
		finding.Message(),
		finding.Severity().String(),
		finding.Status().String(),
		nullString(finding.Resolution()),
		nullTime(finding.ResolvedAt()),
		nullID(finding.ResolvedBy()),
		nullString(finding.ScanID()),
		finding.Fingerprint(),
		nullID(finding.SensorID()),
		metadata,
		finding.CreatedAt(),
		finding.UpdatedAt(),
		nullString(finding.FirstDetectedBranch()),
		nullString(finding.FirstDetectedCommit()),
		nullString(finding.LastSeenBranch()),
		nullString(finding.LastSeenCommit()),
		// SARIF fields
		nullIntPtr(finding.Confidence()),
		nullString(finding.Impact()),
		nullString(finding.Likelihood()),
		pq.Array(finding.VulnerabilityClass()),
		pq.Array(finding.Subcategory()),
		nullString(finding.BaselineState()),
		nullString(finding.Kind()),
		nullFloat64(finding.Rank()),
		finding.OccurrenceCount(),
		nullString(finding.CorrelationID()),
		partialFingerprints,
		relatedLocations,
		stacks,
		attachments,
		pq.Array(finding.WorkItemURIs()),
		nullString(finding.HostedViewerURI()),
		// CTEM fields
		nullString(finding.ExposureVector().String()),
		finding.IsNetworkAccessible(),
		finding.IsInternetAccessible(),
		nullString(finding.AttackPrerequisites()),
		// Priority classification fields (RFC-004)
		nullFloat64(finding.EPSSScore()),
		nullFloat64(finding.EPSSPercentile()),
		finding.IsInKEV(),
		nullTime(finding.KEVDueDate()),
		nullPriorityClass(finding.PriorityClass()),
		nullString(finding.PriorityClassReason()),
		finding.PriorityClassOverride(),
		nullID(finding.PriorityClassOverriddenBy()),
		nullTime(finding.PriorityClassOverriddenAt()),
		finding.IsReachable(),
		finding.ReachableFromCount(),
		nullString(finding.RemediationType().String()),
		nullIntPtr(finding.EstimatedFixTime()),
		nullString(finding.FixComplexity().String()),
		finding.RemedyAvailable(),
		nullString(finding.DataExposureRisk().String()),
		finding.ReputationalImpact(),
		pq.Array(finding.ComplianceImpact()),
		// ASVS fields
		nullString(finding.ASVSSection()),
		nullString(finding.ASVSControlID()),
		nullString(finding.ASVSControlURL()),
		nullIntPtr(finding.ASVSLevel()),
		// Remediation JSONB (contains recommendation, fix_code, fix_regex, steps, references, etc.)
		remediationJSON,
		// Pentest campaign FK (NULL for non-pentest findings)
		nullID(finding.PentestCampaignID()),
		// Creator (NULL for automated scanner findings, set for manually-authored pentest findings)
		nullID(finding.CreatedBy()),
		// Classification columns. Previously omitted from the single-row INSERT, so a
		// freshly-created pentest/manual finding lost its CVSS score+vector and
		// CVE/CWE/OWASP until the first edit (Update() persisted them). Sourced from
		// the same getters Update() and the batch inserter use.
		nullFloat64(finding.CVSSScore()),           // $83
		nullString(finding.CVSSVector()),           // $84
		nullString(finding.CVEID()),                // $85
		pq.Array(finding.CWEIDs()),                 // $86
		pq.Array(finding.OWASPIDs()),               // $87
		nullIngestChannel(finding.IngestChannel()), // $88
		// SLA — persisted on single-row insert too, mirroring the batch path,
		// so a manually-created finding with a deadline keeps it.
		nullTime(finding.SLADeadline()), // $89
		finding.SLAStatus().String(),    // $90
		// Tags. The INSERT used to leave them out, so a new finding's tags
		// (from the manual or pentest form) were lost until an edit.
		pq.Array(finding.Tags()), // $91
		// Rule name. Also left out of the INSERT, so the scanner's rule name
		// (a nuclei template's, a semgrep rule's) arrived only on a re-sighting.
		nullString(finding.RuleName()),  // $92
		finding.FingerprintVersion(),    // $93
		nullJSON(finding.IdentityKey()), // $94
	}
	args = append(args, findingTypeArgs(finding)...) // $95…
	args = append(args, findingNetworkArgs(finding)...)
	args = append(args, findingScannerArgs(finding)...)
	args = append(args, findingIdentityArgs(finding)...)
	args = append(args, findingSLAKEVArgs(finding)...)
	args = append(args, findingObservedArgs(finding)...)
	args = append(args, findingPracticeArgs(finding)...)
	args = append(args, findingVerificationArgs(finding)...)
	args = append(args, findingExploitFeedArgs(finding)...)
	// Who it is assigned to. Left out before, so a pentest finding written with
	// an assignee was stored without one.
	args = append(args, nullID(finding.AssignedTo()), nullTime(finding.AssignedAt()), nullID(finding.AssignedBy()))
	return args, nil
}

// CreateBatch persists multiple findings.
// Deprecated: Use CreateBatchWithResult for better error handling.
func (r *FindingRepository) CreateBatch(ctx context.Context, findings []*vulnerability.Finding) error {
	if len(findings) == 0 {
		return nil
	}
	refused, err := r.refuseOverFindingsLimit(ctx, findings)
	if err != nil {
		return err
	}
	if len(refused) > 0 {
		return fmt.Errorf("%w: %d new findings over the findings plan limit", shared.ErrForbidden, len(refused))
	}
	if err := derivePractices(ctx, r.db, findings); err != nil {
		return err
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := setLocalStatementTimeout(ctx, tx, timeoutBatch); err != nil {
		return err
	}

	// Note: ON CONFLICT preserves user-set status (false_positive, accepted, ignored, resolved)
	// by not including status in the UPDATE SET clause. This ensures findings marked
	// as false_positive by security team remain so across subsequent scans.
	// Only scan metadata (scan_id, updated_at, last_seen_at) is updated for existing findings.
	stmt, err := tx.PrepareContext(ctx, r.upsertQuery())
	if err != nil {
		return fmt.Errorf("failed to prepare statement: %w", err)
	}
	defer stmt.Close()

	for _, finding := range findings {
		if err := r.execFindingInsert(ctx, stmt, finding); err != nil {
			return err
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}

// DefaultBatchChunkSize is the default number of findings per chunk for batch operations.
const DefaultBatchChunkSize = 100

// CreateBatchWithResult persists multiple findings with partial success support.
// Uses chunked transactions to isolate failures - if one chunk fails,
// only that chunk is retried individually to identify the bad finding.
//
// Each row is an upsert on (tenant_id, fingerprint). The result says, per
// input index, whether the row was inserted (Inserted) or an existing finding
// was updated, and the persisted id (IDs). Created counts inserted rows only;
// a row that hit an existing finding (a concurrent ingest won the race) counts
// as Updated, and its in-memory finding is re-pointed at the persisted id so
// no caller acts on an id that does not exist.
func (r *FindingRepository) CreateBatchWithResult(ctx context.Context, findings []*vulnerability.Finding) (*vulnerability.BatchCreateResult, error) {
	result := &vulnerability.BatchCreateResult{
		Errors:   make(map[int]string),
		Inserted: make(map[int]bool),
		IDs:      make(map[int]shared.ID),
	}

	if len(findings) == 0 {
		return result, nil
	}

	// New findings over the organization's findings limit are refused one
	// by one (per-item errors); re-sightings of existing findings and the
	// new findings within the limit are stored.
	refused, err := r.refuseOverFindingsLimit(ctx, findings)
	if err != nil {
		return nil, err
	}
	positions := make([]int, 0, len(findings))
	if len(refused) > 0 {
		kept := make([]*vulnerability.Finding, 0, len(findings)-len(refused))
		for i, f := range findings {
			if msg, ok := refused[i]; ok {
				result.Skipped++
				result.Errors[i] = msg
				continue
			}
			kept = append(kept, f)
			positions = append(positions, i)
		}
		findings = kept
	} else {
		for i := range findings {
			positions = append(positions, i)
		}
	}
	if err := derivePractices(ctx, r.db, findings); err != nil {
		return nil, err
	}

	// Write in fingerprint order: concurrent uploads of overlapping findings
	// then take the unique-index and row locks of the upsert in one order and
	// queue instead of deadlocking. positions keeps each row's input index.
	order := make([]int, len(findings))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return findings[order[a]].Fingerprint() < findings[order[b]].Fingerprint() })
	sortedFindings := make([]*vulnerability.Finding, len(findings))
	sortedPositions := make([]int, len(findings))
	for i, o := range order {
		sortedFindings[i] = findings[o]
		sortedPositions[i] = positions[o]
	}
	findings, positions = sortedFindings, sortedPositions

	record := func(index int, finding *vulnerability.Finding, row upsertedRow) {
		result.IDs[index] = row.id
		result.Inserted[index] = row.inserted
		if row.inserted {
			result.Created++
		} else {
			result.Updated++
		}
		if row.id != finding.ID() {
			finding.AdoptPersistedID(row.id)
		}
	}

	// Process in chunks for better error isolation
	chunkSize := DefaultBatchChunkSize
	for chunkStart := 0; chunkStart < len(findings); chunkStart += chunkSize {
		chunkEnd := chunkStart + chunkSize
		if chunkEnd > len(findings) {
			chunkEnd = len(findings)
		}
		chunk := findings[chunkStart:chunkEnd]

		// Try to insert the entire chunk; a deadlock or serialization
		// failure runs it again rather than dropping to the per-row path.
		var rows []upsertedRow
		err := retryWriteConflict(ctx, func() error {
			var chunkErr error
			rows, chunkErr = r.insertChunk(ctx, chunk)
			return chunkErr
		})
		if err == nil {
			for i, finding := range chunk {
				record(positions[chunkStart+i], finding, rows[i])
			}
			continue
		}

		// Chunk failed - retry individually to identify bad findings
		for i, finding := range chunk {
			globalIndex := positions[chunkStart+i]
			var row upsertedRow
			err := retryWriteConflict(ctx, func() error {
				var rowErr error
				row, rowErr = r.insertSingleFinding(ctx, finding)
				return rowErr
			})
			if err != nil {
				result.Skipped++
				result.Errors[globalIndex] = err.Error()
				continue
			}
			record(globalIndex, finding, row)
		}
	}

	if r.dueForGrowingStats(result.Created) {
		r.refreshGrowingStats(ctx)
	}
	return result, nil
}

// refuseOverFindingsLimit returns, by input index, the findings refused by
// their organization's findings limit, with the refusal as the message. Only
// NEW findings count (a fingerprint the organization does not have yet); the
// first ones in input order are admitted up to the remaining headroom and
// every later one is refused. While the limit is unlimited it costs one
// limit read and no count. When the limit cannot be read every new finding
// is refused (fail-closed).
func (r *FindingRepository) refuseOverFindingsLimit(ctx context.Context, findings []*vulnerability.Finding) (map[int]string, error) {
	if r.limits == nil {
		return nil, nil
	}
	byTenant := map[shared.ID][]int{}
	for i, f := range findings {
		byTenant[f.TenantID()] = append(byTenant[f.TenantID()], i)
	}
	refused := map[int]string{}
	for tenantID, idx := range byTenant {
		room, herr := r.headroom(ctx, tenantID, limits.Findings)
		if herr == nil && room == limits.Unlimited {
			continue
		}
		var lim *limits.ErrLimitReached
		if herr != nil && !errors.As(herr, &lim) {
			return nil, herr // an invalid key: a programming error
		}
		fps := make([]string, 0, len(idx))
		for _, i := range idx {
			fps = append(fps, findings[i].Fingerprint())
		}
		fresh, err := r.newFingerprints(ctx, tenantID, fps)
		if err != nil {
			return nil, err
		}
		// The refusal each new finding over the limit gets.
		msg := "plan limit reached: findings; this new finding was not stored"
		if herr != nil {
			room, msg = 0, herr.Error()+"; this new finding was not stored"
		}
		admitted := map[string]bool{}
		n := 0
		for _, i := range idx {
			fp := findings[i].Fingerprint()
			if !fresh[fp] || admitted[fp] {
				continue
			}
			if len(admitted) < room {
				admitted[fp] = true
				continue
			}
			refused[i] = msg
			n++
		}
		if herr == nil {
			r.recordRefusals(limits.Findings, n)
		}
	}
	return refused, nil
}

// newFingerprints returns the fingerprints the organization has no finding for.
func (r *FindingRepository) newFingerprints(ctx context.Context, tenantID shared.ID, fps []string) (map[string]bool, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT b.fp
		  FROM unnest($2::text[]) AS b(fp)
		 WHERE NOT EXISTS (SELECT 1 FROM findings f WHERE f.tenant_id = $1 AND f.fingerprint = b.fp)`,
		tenantID.String(), pq.Array(fps))
	if err != nil {
		return nil, fmt.Errorf("count new findings: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			return nil, fmt.Errorf("scan new finding: %w", err)
		}
		out[fp] = true
	}
	return out, rows.Err()
}

// upsertedRow is what the finding upsert returns for one row.
type upsertedRow struct {
	id       shared.ID
	inserted bool
}

// findingUpsertReturningSQL makes the upsert report the persisted id and
// whether the row was inserted: xmax is 0 for a freshly inserted tuple and the
// updating transaction's id for one that ON CONFLICT DO UPDATE touched.
const findingUpsertReturningSQL = "\nRETURNING id, fingerprint, (xmax = 0) AS inserted"

// insertChunk inserts a chunk of findings in a SINGLE multi-row INSERT and
// returns, in input order, the persisted row for each finding.
//
// Previously this looped a prepared statement once per finding (N round-trips
// per chunk). A single multi-row INSERT collapses that to one round-trip,
// which dominates ingest latency for large scan reports. The statement is
// atomic on its own, so no explicit transaction is needed.
//
// On failure (including the case where the same chunk contains two findings
// with an identical (tenant_id, fingerprint) — which ON CONFLICT cannot update
// twice in one statement), CreateBatchWithResult falls back to per-row
// inserts, preserving partial-success error isolation.
func (r *FindingRepository) insertChunk(ctx context.Context, findings []*vulnerability.Finding) ([]upsertedRow, error) {
	if len(findings) == 0 {
		return nil, nil
	}

	args := make([]any, 0, len(findings)*findingInsertColumnCount)
	for _, finding := range findings {
		rowArgs, err := findingInsertArgs(finding)
		if err != nil {
			return nil, err
		}
		args = append(args, rowArgs...)
	}

	query := findingInsertColumnsSQL() + "\nVALUES " + findingValuesPlaceholders(len(findings)) + "\n" + findingUpsertConflictSQL() + findingUpsertReturningSQL

	// WriteRows: an API key's upload carries a label.
	dbRows, err := r.db.WriteRows(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to batch insert findings: %w", err)
	}
	defer dbRows.Close()

	// RETURNING order is not guaranteed to follow VALUES order; match rows
	// back by fingerprint, which is unique within a successful statement.
	byFingerprint := make(map[string]upsertedRow, len(findings))
	for dbRows.Next() {
		var idStr, fp string
		var row upsertedRow
		if err := dbRows.Scan(&idStr, &fp, &row.inserted); err != nil {
			return nil, fmt.Errorf("failed to scan inserted finding: %w", err)
		}
		id, err := shared.IDFromString(idStr)
		if err != nil {
			return nil, fmt.Errorf("failed to parse inserted finding id: %w", err)
		}
		row.id = id
		byFingerprint[fp] = row
	}
	if err := dbRows.Err(); err != nil {
		return nil, fmt.Errorf("failed to batch insert findings: %w", err)
	}

	out := make([]upsertedRow, len(findings))
	for i, finding := range findings {
		row, ok := byFingerprint[finding.Fingerprint()]
		if !ok {
			return nil, fmt.Errorf("batch insert returned no row for fingerprint %s", finding.Fingerprint())
		}
		out[i] = row
	}
	return out, nil
}

// insertSingleFinding upserts a single finding and returns the persisted row.
func (r *FindingRepository) insertSingleFinding(ctx context.Context, finding *vulnerability.Finding) (upsertedRow, error) {
	args, err := findingInsertArgs(finding)
	if err != nil {
		return upsertedRow{}, err
	}
	var (
		row   upsertedRow
		idStr string
		fp    string
	)
	if err := r.db.WriteRow(ctx, r.upsertQuery()+findingUpsertReturningSQL, args...).Scan(&idStr, &fp, &row.inserted); err != nil {
		return upsertedRow{}, fmt.Errorf("failed to insert finding: %w", err)
	}
	if row.id, err = shared.IDFromString(idStr); err != nil {
		return upsertedRow{}, fmt.Errorf("failed to parse inserted finding id: %w", err)
	}
	return row, nil
}

// upsertQuery returns the single-row INSERT ... ON CONFLICT query for findings
// (used by the per-row fallback path). It is the column header + a one-row
// VALUES tuple + the shared conflict clause.
func (r *FindingRepository) upsertQuery() string {
	return findingInsertColumnsSQL() + "\nVALUES " + findingValuesPlaceholders(1) + "\n" + findingUpsertConflictSQL()
}

// findingValuesPlaceholders builds the VALUES tuples for rowCount rows, e.g.
// "($1,...,$81),($82,...,$162)". Placeholder numbering is contiguous across
// rows so it lines up with a flattened argument slice.
func findingValuesPlaceholders(rowCount int) string {
	var b strings.Builder
	n := 0
	for row := 0; row < rowCount; row++ {
		if row > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('(')
		for col := 0; col < findingInsertColumnCount; col++ {
			if col > 0 {
				b.WriteByte(',')
			}
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
		}
		b.WriteByte(')')
	}
	return b.String()
}

// findingInsertColumnsSQL is the INSERT INTO findings (...) column header.
func findingInsertColumnsSQL() string {
	return `
		INSERT INTO findings (
			id, tenant_id, vulnerability_id, asset_id, branch_id, component_id, source,
			tool_name, tool_id, tool_version, rule_id, file_path, start_line, end_line,
			start_column, end_column, snippet, context_snippet, context_start_line,
			title, description, message, severity, status,
			resolution, resolved_at, resolved_by, scan_id, fingerprint,
			sensor_id, metadata, created_at, updated_at,
			first_detected_branch, first_detected_commit, last_seen_branch, last_seen_commit,
			confidence, impact, likelihood, vulnerability_class, subcategory,
			baseline_state, kind, rank, occurrence_count, correlation_id,
			partial_fingerprints, related_locations, stacks, attachments, work_item_uris, hosted_viewer_uri,
			exposure_vector, is_network_accessible, is_internet_accessible, attack_prerequisites,
			epss_score, epss_percentile, is_in_kev, kev_due_date,
			priority_class, priority_class_reason, priority_class_override, priority_class_overridden_by, priority_class_overridden_at,
			is_reachable, reachable_from_count,
			remediation_type, estimated_fix_time, fix_complexity, remedy_available,
			data_exposure_risk, reputational_impact, compliance_impact,
			asvs_section, asvs_control_id, asvs_control_url, asvs_level,
			remediation, pentest_campaign_id,
			cvss_score, cvss_vector, cve_id, cwe_ids, owasp_ids,
			ingest_channel,
			sla_deadline, sla_status, tags, rule_name,
			last_seen_tool,
			fingerprint_version, identity_key,
			` + findingTypeColumnsSQL + `,
			` + findingNetworkColumnsSQL + `,
			` + findingScannerColumnsSQL + `,
			` + findingIdentityColumnsSQL + `,
			` + findingSLAKEVColumnsSQL + `,
			` + findingObservedColumnsSQL + `,
			` + findingPracticeColumnsSQL + `,
			` + findingVerificationColumnsSQL + `,
			` + findingExploitFeedColumnsSQL + `
		)`
}

// findingUpsertConflictSQL is the shared ON CONFLICT clause appended after the
// VALUES tuples for both the single-row and multi-row finding inserts.
func findingUpsertConflictSQL() string {
	return `
		ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET
			component_id = EXCLUDED.component_id,
			branch_id = COALESCE(EXCLUDED.branch_id, findings.branch_id),
			tool_id = COALESCE(EXCLUDED.tool_id, findings.tool_id),
			-- COALESCE, not overwrite. The upsert already writes sensor_id and
			-- scan_id last-writer-wins while leaving source and tool_name at
			-- the first writer's values, so a merged finding reports one
			-- scan's technique beside another scan's sensor. Adding a third
			-- rule to that mix makes it worse. Keeping the first recorded
			-- channel while still filling a NULL means the column answers one
			-- question consistently — "which channel first told us" — until
			-- provenance moves to the sighting table it belongs on. See
			-- docs/architecture/decisions/004-finding-provenance.md.
			ingest_channel = COALESCE(findings.ingest_channel, EXCLUDED.ingest_channel),
			-- The version belongs to tool_name (the first reporter): a later
			-- sighting by another tool must not pair its version with it.
			tool_version = CASE WHEN findings.tool_name = EXCLUDED.tool_name
				THEN EXCLUDED.tool_version ELSE findings.tool_version END,
			-- Text: the primary (first reporting) tool refreshes it, another
			-- tool only fills an empty value (finding-source-records.md).
			-- A secret's match, lines and position are one picture.
			snippet = ` + secretPictureSQL("COALESCE(NULLIF(EXCLUDED.snippet, ''), findings.snippet)", "findings.snippet", primaryTextSQL("snippet")) + `,
			context_snippet = ` + secretPictureSQL("EXCLUDED.context_snippet", "findings.context_snippet",
		"COALESCE(EXCLUDED.context_snippet, findings.context_snippet)") + `,
			context_start_line = ` + secretPictureSQL("EXCLUDED.context_start_line", "findings.context_start_line",
		"COALESCE(EXCLUDED.context_start_line, findings.context_start_line)") + `,
			start_line = ` + secretPositionSQL("start_line") + `,
			end_line = ` + secretPositionSQL("end_line") + `,
			start_column = ` + secretPositionSQL("start_column") + `,
			end_column = ` + secretPositionSQL("end_column") + `,
			title = ` + primaryTextSQL("title") + `,
			description = ` + primaryTextSQL("description") + `,
			message = ` + primaryTextSQL("message") + `,
			-- An agent's severity override stands: the reported severity
			-- then moves source_severity only.
			` + reportedSeveritySetSQL("findings.", "EXCLUDED.severity") + `,
			-- An edge report (tool "edge:<adapter>", a name only edge
			-- ingests may use) is evidence: it never takes the
			-- scan identity of the source that owns the finding.
			scan_id = CASE WHEN EXCLUDED.tool_name LIKE 'edge:%' THEN findings.scan_id ELSE EXCLUDED.scan_id END,
			-- The tool of the sighting moves with scan_id (interim
			-- auto-resolve guard); tool_name stays the first reporter.
			last_seen_tool = CASE WHEN EXCLUDED.tool_name LIKE 'edge:%' THEN findings.last_seen_tool
				ELSE COALESCE(EXCLUDED.last_seen_tool, findings.last_seen_tool) END,
			sensor_id = CASE WHEN EXCLUDED.tool_name LIKE 'edge:%' THEN findings.sensor_id ELSE EXCLUDED.sensor_id END,
			-- A sighting: a stale finding is present again.
			observation_state = 'present',
			-- Existing keys win, new keys are added. This path is only reached
			-- when two ingests race on a new fingerprint or one batch repeats
			-- it (a normal re-sighting goes through EnrichBatchByFingerprints,
			-- which merges metadata in Go). Overwriting dropped whatever the
			-- first writer, or a user in the meantime, had stored.
			metadata = CASE WHEN ` + newSecretPictureSQL + ` THEN EXCLUDED.metadata - '` + vulnerability.FindingMetaSecretFacts + `' ELSE EXCLUDED.metadata END
				|| COALESCE(findings.metadata, '{}'::jsonb) || CASE WHEN ` + takesSecretPictureSQL + `
				THEN jsonb_build_object('` + vulnerability.FindingMetaSecretFacts + `', EXCLUDED.metadata->'` + vulnerability.FindingMetaSecretFacts + `')
				ELSE '{}'::jsonb END,
			updated_at = EXCLUDED.updated_at,
			last_seen_branch = EXCLUDED.last_seen_branch,
			last_seen_commit = EXCLUDED.last_seen_commit,
			confidence = EXCLUDED.confidence,
			impact = EXCLUDED.impact,
			likelihood = EXCLUDED.likelihood,
			vulnerability_class = EXCLUDED.vulnerability_class,
			subcategory = EXCLUDED.subcategory,
			baseline_state = EXCLUDED.baseline_state,
			kind = EXCLUDED.kind,
			rank = EXCLUDED.rank,
			-- Re-ingest of an existing fingerprint is a re-sighting: count it.
			-- Was EXCLUDED.occurrence_count (the new insert value, always 1), so
			-- occurrence_count never moved past 1 despite re-sightings.
			occurrence_count = findings.occurrence_count + 1,` + decisionSightingSetSQL("findings") + `,
			correlation_id = EXCLUDED.correlation_id,
			partial_fingerprints = EXCLUDED.partial_fingerprints,
			related_locations = EXCLUDED.related_locations,
			stacks = EXCLUDED.stacks,
			attachments = EXCLUDED.attachments,
			-- work_item_uris (ticket links) is never taken from the incoming
			-- row: a scanner never knows the tickets, and EXCLUDED is always
			-- empty, so assigning it erased the links.
			hosted_viewer_uri = EXCLUDED.hosted_viewer_uri,
			exposure_vector = EXCLUDED.exposure_vector,
			is_network_accessible = EXCLUDED.is_network_accessible,
			is_internet_accessible = EXCLUDED.is_internet_accessible,
			attack_prerequisites = EXCLUDED.attack_prerequisites,
			priority_class_override = findings.priority_class_override,
			priority_class_overridden_by = findings.priority_class_overridden_by,
			priority_class_overridden_at = findings.priority_class_overridden_at,
			is_reachable = EXCLUDED.is_reachable,
			reachable_from_count = EXCLUDED.reachable_from_count,
			remediation_type = EXCLUDED.remediation_type,
			estimated_fix_time = EXCLUDED.estimated_fix_time,
			fix_complexity = EXCLUDED.fix_complexity,
			remedy_available = EXCLUDED.remedy_available,
			data_exposure_risk = EXCLUDED.data_exposure_risk,
			reputational_impact = EXCLUDED.reputational_impact,
			compliance_impact = EXCLUDED.compliance_impact,
			asvs_section = COALESCE(EXCLUDED.asvs_section, findings.asvs_section),
			asvs_control_id = COALESCE(EXCLUDED.asvs_control_id, findings.asvs_control_id),
			asvs_control_url = COALESCE(EXCLUDED.asvs_control_url, findings.asvs_control_url),
			asvs_level = COALESCE(EXCLUDED.asvs_level, findings.asvs_level),
			remediation = ` + adviceConflictSQL + `,
			-- Classification and what was computed for the CVE: the rule of
			-- the enrichment (Finding.enrichClassification). An empty value of
			-- the report empties nothing, and what a person decided stays.
			` + classificationConflictSQL() + `,
			-- SLA: the incoming row's deadline was computed at ingest from now
			-- and its (possibly re-classified) priority. An existing deadline of
			-- an open finding only tightens (min of the two); a closed finding
			-- keeps its own; a missing computation (applier failure) never wipes
			-- one. sla_status is recomputed from the kept deadline.
			sla_deadline = CASE
				WHEN EXCLUDED.sla_deadline IS NULL THEN findings.sla_deadline
				WHEN findings.sla_deadline IS NULL THEN EXCLUDED.sla_deadline
				WHEN NOT is_open_finding_status(findings.status) THEN findings.sla_deadline
				ELSE LEAST(findings.sla_deadline, EXCLUDED.sla_deadline) END,
			sla_status = CASE
				WHEN EXCLUDED.sla_deadline IS NULL THEN findings.sla_status
				WHEN findings.sla_deadline IS NULL THEN EXCLUDED.sla_status
				WHEN NOT is_open_finding_status(findings.status) THEN findings.sla_status
				WHEN EXCLUDED.sla_deadline < findings.sla_deadline THEN EXCLUDED.sla_status
				ELSE findings.sla_status END,
			-- Tags merge on a re-sighting, the rule EnrichFrom applies on the
			-- enrich path: the stored tags (a user may have set them) stay
			-- first, new non-empty ones not already there are appended, and
			-- the list stops at vulnerability.MaxFindingTags.
			tags = ` + findingTagsMergeSQL("findings.tags", "EXCLUDED.tags") + `,
			-- Rule name: first non-empty one wins, as in EnrichFrom.
			rule_name = COALESCE(NULLIF(findings.rule_name, ''), EXCLUDED.rule_name)` +
		findingTypeConflictSQL() + findingNetworkConflictSQL() + findingScannerConflictSQL() + findingIdentityConflictSQL() + findingSLAKEVConflictSQL() + findingPracticeConflictSQL() + findingVerificationConflictSQL() + "\n\t"
}

// primaryToolSQL is true when the incoming row comes from the stored
// finding's primary source, its first reporting tool
// (vulnerability.IsPrimaryTool). A finding a person entered has none.
const primaryToolSQL = `(btrim(findings.tool_name) <> '' AND lower(btrim(findings.tool_name)) = lower(btrim(EXCLUDED.tool_name))
				AND NOT ` + enteredByPersonSQL + `)`

// The rule of Finding.EnrichFrom for a secret's picture (secretPictureAfter):
// a sighting that says how it read the lines replaces it when it comes from
// the finding's own tool, or when the finding has none.
const (
	newSecretPictureSQL    = `(COALESCE(EXCLUDED.metadata->'` + vulnerability.FindingMetaSecretFacts + `'->>'lines', '') <> '')`
	storedSecretPictureSQL = `(COALESCE(findings.metadata->'` + vulnerability.FindingMetaSecretFacts + `'->>'lines', '') <> '')`
	takesSecretPictureSQL  = `(` + newSecretPictureSQL + ` AND (` + primaryToolSQL + ` OR (NOT ` + storedSecretPictureSQL + ` AND COALESCE(findings.context_snippet, '') = '')))`
)

// secretPictureSQL is a column of a secret's picture: the new value, the
// stored one, or what the column's usual rule gives when there is no picture.
func secretPictureSQL(incoming, stored, otherwise string) string {
	return `CASE WHEN ` + takesSecretPictureSQL + ` THEN ` + incoming + `
				WHEN ` + storedSecretPictureSQL + ` THEN ` + stored + ` ELSE ` + otherwise + ` END`
}

// secretPositionSQL moves a position column with a new picture only.
func secretPositionSQL(col string) string {
	return `CASE WHEN ` + takesSecretPictureSQL + ` AND EXCLUDED.start_line > 0 THEN EXCLUDED.` + col + ` ELSE findings.` + col + ` END`
}

// primaryTextSQL merges a text column of a re-sighting: the primary tool
// replaces it with a non-empty value, another tool only fills an empty one.
func primaryTextSQL(col string) string {
	return `CASE WHEN ` + primaryToolSQL + ` THEN COALESCE(NULLIF(EXCLUDED.` + col + `, ''), findings.` + col + `)
				ELSE COALESCE(NULLIF(findings.` + col + `, ''), EXCLUDED.` + col + `) END`
}

// findingTagsMergeSQL is the SQL expression merging a stored and an incoming
// tag array: stored tags first, in order, then incoming tags not already
// present; empty strings dropped; at most vulnerability.MaxFindingTags.
// It mirrors Finding.EnrichFrom so both re-ingest paths store the same list.
func findingTagsMergeSQL(stored, incoming string) string {
	return `COALESCE((SELECT array_agg(m.t ORDER BY m.ord) FROM (
				SELECT u.t, min(u.ord) AS ord
				FROM unnest(COALESCE(` + stored + `, '{}'::text[]) || COALESCE(` + incoming + `, '{}'::text[]))
					WITH ORDINALITY AS u(t, ord)
				WHERE u.t <> ''
				GROUP BY u.t
				ORDER BY min(u.ord)
				LIMIT ` + strconv.Itoa(vulnerability.MaxFindingTags) + `
			) m), '{}'::text[])`
}

// execFindingInsert executes the insert for a single finding using prepared statement.
func (r *FindingRepository) execFindingInsert(ctx context.Context, stmt *sql.Stmt, finding *vulnerability.Finding) error {
	args, err := findingInsertArgs(finding)
	if err != nil {
		return err
	}
	if _, err := stmt.ExecContext(ctx, args...); err != nil {
		return fmt.Errorf("failed to insert finding: %w", err)
	}
	return nil
}

// findingInsertColumnCount is the number of columns in the findings INSERT.
// It MUST stay in sync with findingInsertColumnsSQL and findingInsertArgs.
const findingInsertColumnCount = 94 + findingTypeColumnCount + findingNetworkColumnCount + findingScannerColumnCount + findingIdentityColumnCount + findingSLAKEVColumnCount +
	findingObservedColumnCount + findingPracticeColumnCount + findingVerificationColumnCount + findingExploitFeedColumnCount

// findingInsertArgs returns the ordered argument list for a single findings
// INSERT row. Shared by the single-row prepared-statement path and the
// multi-row batch insert so the column order has one source of truth.
func findingInsertArgs(finding *vulnerability.Finding) ([]any, error) {
	metadata, err := json.Marshal(withoutRequestResponses(finding.Metadata()))
	if err != nil {
		return nil, fmt.Errorf("failed to marshal metadata: %w", err)
	}

	partialFingerprints, relatedLocations, stacks, attachments, err := marshalFindingSARIFFields(finding)
	if err != nil {
		return nil, err
	}

	remediationJSON := marshalRemediation(finding.Remediation())

	return append([]any{
		finding.ID().String(),
		finding.TenantID().String(),
		nullID(finding.VulnerabilityID()),
		nullIDValue(finding.AssetID()), // pentest findings may have no asset
		nullID(finding.BranchID()),
		nullID(finding.ComponentID()),
		finding.Source().String(),
		finding.ToolName(),
		nullID(finding.ToolID()),
		nullString(finding.ToolVersion()),
		nullString(finding.RuleID()),
		nullString(finding.FilePath()),
		finding.StartLine(),
		finding.EndLine(),
		finding.StartColumn(),
		finding.EndColumn(),
		nullString(finding.Snippet()),
		nullString(finding.ContextSnippet()),
		nullInt(finding.ContextStartLine()),
		nullString(finding.Title()),
		nullString(finding.Description()),
		finding.Message(),
		finding.Severity().String(),
		finding.Status().String(),
		nullString(finding.Resolution()),
		nullTime(finding.ResolvedAt()),
		nullID(finding.ResolvedBy()),
		nullString(finding.ScanID()),
		finding.Fingerprint(),
		nullID(finding.SensorID()),
		metadata,
		finding.CreatedAt(),
		finding.UpdatedAt(),
		nullString(finding.FirstDetectedBranch()),
		nullString(finding.FirstDetectedCommit()),
		nullString(finding.LastSeenBranch()),
		nullString(finding.LastSeenCommit()),
		// SARIF fields
		nullIntPtr(finding.Confidence()),
		nullString(finding.Impact()),
		nullString(finding.Likelihood()),
		pq.Array(finding.VulnerabilityClass()),
		pq.Array(finding.Subcategory()),
		nullString(finding.BaselineState()),
		nullString(finding.Kind()),
		nullFloat64(finding.Rank()),
		finding.OccurrenceCount(),
		nullString(finding.CorrelationID()),
		partialFingerprints,
		relatedLocations,
		stacks,
		attachments,
		pq.Array(finding.WorkItemURIs()),
		nullString(finding.HostedViewerURI()),
		// CTEM fields
		nullString(finding.ExposureVector().String()),
		finding.IsNetworkAccessible(),
		finding.IsInternetAccessible(),
		nullString(finding.AttackPrerequisites()),
		// Priority classification fields (RFC-004)
		nullFloat64(finding.EPSSScore()),
		nullFloat64(finding.EPSSPercentile()),
		finding.IsInKEV(),
		nullTime(finding.KEVDueDate()),
		nullPriorityClass(finding.PriorityClass()),
		nullString(finding.PriorityClassReason()),
		finding.PriorityClassOverride(),
		nullID(finding.PriorityClassOverriddenBy()),
		nullTime(finding.PriorityClassOverriddenAt()),
		finding.IsReachable(),
		finding.ReachableFromCount(),
		nullString(finding.RemediationType().String()),
		nullIntPtr(finding.EstimatedFixTime()),
		nullString(finding.FixComplexity().String()),
		finding.RemedyAvailable(),
		nullString(finding.DataExposureRisk().String()),
		finding.ReputationalImpact(),
		pq.Array(finding.ComplianceImpact()),
		// ASVS fields
		nullString(finding.ASVSSection()),
		nullString(finding.ASVSControlID()),
		nullString(finding.ASVSControlURL()),
		nullIntPtr(finding.ASVSLevel()),
		// Remediation JSONB (contains recommendation, fix_code, fix_regex)
		remediationJSON,
		// Pentest campaign reference
		nullIDPtr(finding.PentestCampaignID()),
		// Denormalized classification columns. Previously omitted from the batch
		// (and single-row upsert) header, so scanner findings — which ingest via
		// this path — persisted with NULL cve_id/cvss/cwe/owasp on first sight and
		// were under-reported by groupByCVE / the CVE filter / FindRelatedCVEs
		// until a later re-ingest backfilled them. Same serialization Create uses.
		nullFloat64(finding.CVSSScore()),
		nullString(finding.CVSSVector()),
		nullString(finding.CVEID()),
		pq.Array(finding.CWEIDs()),
		pq.Array(finding.OWASPIDs()),
		// Provenance channel — NULL when unrecorded.
		nullIngestChannel(finding.IngestChannel()),
		// SLA — deadline computed at ingest by the applier (F3); status is
		// always a valid enum value (defaults to not_applicable). Persisting
		// these is what makes SLA escalation + the dashboard breach counter
		// work; previously they were computed in memory and never written.
		nullTime(finding.SLADeadline()),
		finding.SLAStatus().String(),
		// Tags. Left out of the INSERT until now, so every ingested finding
		// was stored with tags = '{}' whatever the report sent.
		pq.Array(finding.Tags()),
		// Rule name, left out with the tags: a nuclei template's or semgrep
		// rule's name arrived only on a re-sighting.
		nullString(finding.RuleName()),
		// Tool of this sighting (interim auto-resolve guard).
		nullString(finding.LastSeenTool()),
		// Identity recipe version and tuple (RFC-043 §6).
		finding.FingerprintVersion(),
		nullJSON(finding.IdentityKey()),
	}, append(append(append(append(append(append(findingTypeArgs(finding), findingNetworkArgs(finding)...), findingScannerArgs(finding)...), findingIdentityArgs(finding)...), findingSLAKEVArgs(finding)...), findingObservedArgs(finding)...), append(append(findingPracticeArgs(finding), findingVerificationArgs(finding)...), findingExploitFeedArgs(finding)...)...)...), nil
}

// PentestCampaignRole returns the user's role in a pentest campaign of the
// tenant, or "" when the user is not a member.
func (r *FindingRepository) PentestCampaignRole(ctx context.Context, tenantID, campaignID, userID string) (string, error) {
	q := "SELECT " + campaignaccess.RoleSQL("$1", "$2", "$3")
	var role sql.NullString
	err := r.db.QueryRowContext(ctx, q, tenantID, campaignID, userID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return role.String, nil
}

// PentestFindingPublishedToClient reports whether the tenant's pentest
// finding was published to its campaign client at least once; false for a
// finding that does not exist in the tenant or is not a pentest finding.
func (r *FindingRepository) PentestFindingPublishedToClient(ctx context.Context, tenantID, findingID shared.ID) (bool, error) {
	var published bool
	err := r.db.QueryRowContext(ctx,
		`SELECT `+campaignaccess.PublishedToClientSQL("f")+`
		 FROM findings f WHERE f.id = $1 AND f.tenant_id = $2 AND f.source = 'pentest'`,
		findingID.String(), tenantID.String()).Scan(&published)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lookup pentest finding publication: %w", err)
	}
	return published, nil
}

var _ vulnerability.PentestPublicationReader = (*FindingRepository)(nil)

// PentestFindingsNotPublishedToClient counts the given findings that are not
// pentest findings of the tenant's campaign published to its client: a
// finding that is missing, in another tenant or campaign, not a pentest
// finding, or not published counts.
func (r *FindingRepository) PentestFindingsNotPublishedToClient(ctx context.Context, tenantID, campaignID shared.ID, findingIDs []shared.ID) (int, error) {
	if len(findingIDs) == 0 {
		return 0, nil
	}
	ids := make([]string, 0, len(findingIDs))
	for _, id := range findingIDs {
		ids = append(ids, id.String())
	}
	var published int
	err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM findings f
		 WHERE f.tenant_id = $1 AND f.pentest_campaign_id = $2 AND f.source = 'pentest'
		   AND f.id = ANY($3::uuid[]) AND `+campaignaccess.PublishedToClientSQL("f"),
		tenantID.String(), campaignID.String(), pq.StringArray(ids)).Scan(&published)
	if err != nil {
		return 0, fmt.Errorf("count unpublished pentest findings: %w", err)
	}
	distinct := map[string]struct{}{}
	for _, id := range ids {
		distinct[id] = struct{}{}
	}
	return len(distinct) - published, nil
}

var _ vulnerability.PentestPublicationBatchReader = (*FindingRepository)(nil)

// GetByID retrieves a finding by ID.
// Security: Requires tenantID to prevent cross-tenant data access (IDOR prevention).
func (r *FindingRepository) GetByID(ctx context.Context, tenantID, id shared.ID) (*vulnerability.Finding, error) {
	query := r.selectQuery() + " WHERE id = $1 AND tenant_id = $2"
	row := r.db.QueryRowContext(ctx, query, id.String(), tenantID.String())
	return r.scanFinding(row, vulnerability.FindingNotFoundError(id))
}

// GetByIDs retrieves multiple findings by IDs within a tenant (batch fetch).
func (r *FindingRepository) GetByIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]*vulnerability.Finding, error) {
	if len(ids) == 0 {
		return nil, nil
	}

	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = id.String()
	}

	query := r.selectQuery() + " WHERE tenant_id = $1 AND id = ANY($2::uuid[])"
	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), pq.Array(idStrs))
	if err != nil {
		return nil, fmt.Errorf("failed to get findings by ids: %w", err)
	}
	defer rows.Close()

	results := make([]*vulnerability.Finding, 0, len(ids))
	for rows.Next() {
		f, err := r.scanFindingFromRows(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan finding: %w", err)
		}
		results = append(results, f)
	}
	return results, rows.Err()
}

// Update updates an existing finding.
// Security: Uses finding.TenantID() to ensure tenant isolation in SQL WHERE clause.
func (r *FindingRepository) Update(ctx context.Context, finding *vulnerability.Finding) error {
	// Read-only AI assistance never writes (docs/architecture/ai-analysis.md).
	if err := aianalysis.RefuseAssist(ctx); err != nil {
		return err
	}
	// Merge sourceMetadata INTO metadata for persistence. The pentest module
	// stores steps_to_reproduce, poc_code, business_impact, etc. in
	// sourceMetadata, but the DB has a single `metadata` JSONB column. Both
	// Create() and Update() perform this same merge so pentest fields persist
	// through the finding's whole lifecycle.
	mergedMeta := finding.Metadata()
	if mergedMeta == nil {
		mergedMeta = make(map[string]any)
	}
	if sm := finding.SourceMetadata(); sm != nil {
		for k, v := range sm {
			mergedMeta[k] = v
		}
	}
	metadata, err := json.Marshal(withoutRequestResponses(mergedMeta))
	if err != nil {
		return fmt.Errorf("failed to marshal metadata: %w", err)
	}

	remediationJSON := marshalRemediation(finding.Remediation())

	// Security: Include tenant_id in WHERE clause to prevent cross-tenant updates.
	// NOTE: This UPDATE covers ALL mutable columns — including title, description,
	// tags, classification, and source_metadata. The original version only updated
	// scanner-oriented fields, which meant pentest edit operations silently lost data.
	query := `
		UPDATE findings SET
			vulnerability_id = $2, component_id = $3, tool_id = $4, tool_version = $5, snippet = $6,
			message = $7, severity = $8, status = $9, resolution = $10, closure_reason = $11, verification = $43,
			resolved_at = $12, resolved_by = $13, scan_id = $14, metadata = $15, updated_at = $16,
			assigned_to = $17, assigned_at = $18, assigned_by = $19,
			title = $21, description = $22, tags = $23,
			cvss_score = $24, cvss_vector = $25, cve_id = $26, cwe_ids = $27, owasp_ids = $28,
			remediation = $29,
			epss_score = $30, epss_percentile = $31, is_in_kev = $32, kev_due_date = $33,
			priority_class = $34, priority_class_reason = $35,
			priority_class_override = $36, priority_class_overridden_by = $37, priority_class_overridden_at = $38,
			is_reachable = $39, reachable_from_count = $40,
			sla_deadline = $41, sla_status = $42,
			acceptance_expires_at = CASE WHEN $9::varchar = 'accepted'
				THEN COALESCE(acceptance_expires_at, NOW() + ` + defaultAcceptanceIntervalSQL + `)
				ELSE acceptance_expires_at END,
			` + findingTypeUpdateSQL(44) + `
		WHERE id = $1 AND tenant_id = $20
	`

	args := []any{
		finding.ID().String(),                        // $1
		nullID(finding.VulnerabilityID()),            // $2
		nullID(finding.ComponentID()),                // $3
		nullID(finding.ToolID()),                     // $4
		nullString(finding.ToolVersion()),            // $5
		nullString(finding.Snippet()),                // $6
		finding.Message(),                            // $7
		finding.Severity().String(),                  // $8
		finding.Status().String(),                    // $9
		nullString(finding.Resolution()),             // $10
		nullString(finding.ClosureReason().String()), // $11
		nullTime(finding.ResolvedAt()),               // $12
		nullID(finding.ResolvedBy()),                 // $13
		nullString(finding.ScanID()),                 // $14
		metadata,                                     // $15
		finding.UpdatedAt(),                          // $16
		nullID(finding.AssignedTo()),                 // $17
		nullTime(finding.AssignedAt()),               // $18
		nullID(finding.AssignedBy()),                 // $19
		finding.TenantID().String(),                  // $20 (WHERE)
		nullString(finding.Title()),                  // $21
		nullString(finding.Description()),            // $22
		pq.Array(finding.Tags()),                     // $23
		nullFloat64(finding.CVSSScore()),             // $24
		nullString(finding.CVSSVector()),             // $25
		nullString(finding.CVEID()),                  // $26
		pq.Array(finding.CWEIDs()),                   // $27
		pq.Array(finding.OWASPIDs()),                 // $28
		remediationJSON,                              // $29
		// Priority classification (RFC-004)
		nullFloat64(finding.EPSSScore()),              // $30
		nullFloat64(finding.EPSSPercentile()),         // $31
		finding.IsInKEV(),                             // $32
		nullTime(finding.KEVDueDate()),                // $33
		nullPriorityClass(finding.PriorityClass()),    // $34
		nullString(finding.PriorityClassReason()),     // $35
		finding.PriorityClassOverride(),               // $36
		nullID(finding.PriorityClassOverriddenBy()),   // $37
		nullTime(finding.PriorityClassOverriddenAt()), // $38
		finding.IsReachable(),                         // $39
		finding.ReachableFromCount(),                  // $40
		// SLA — recomputed by the reclassifier on priority escalation and
		// persisted here so the tightened deadline actually takes effect.
		nullTime(finding.SLADeadline()),             // $41
		finding.SLAStatus().String(),                // $42
		nullString(finding.Verification().String()), // $43
	}
	args = append(args, findingTypeArgs(finding)...) // $44…
	// The organization sub-status (RFC-110) travels with the row; the
	// database drops it when the status moved without a new one.
	args = append(args, nullID(finding.SubStatusID()))
	query = strings.Replace(query, "\n\t\tWHERE id = $1 AND tenant_id = $20",
		fmt.Sprintf(",\n\t\t\tsub_status_id = $%d\n\t\tWHERE id = $1 AND tenant_id = $20", len(args)), 1)
	// The known exploited cap flag travels with the deadline (the guard
	// trigger keeps both when it refuses a later deadline).
	args = append(args, finding.SLAKEVCapped())
	query = strings.Replace(query, "\n\t\tWHERE id = $1 AND tenant_id = $20",
		fmt.Sprintf(",\n\t\t\tsla_kev_capped = $%d\n\t\tWHERE id = $1 AND tenant_id = $20", len(args)), 1)
	// The practice travels with the row: it changes only when the type
	// does (SetFindingType), and a row never derived keeps its NULL reason.
	args = append(args, findingPracticeArgs(finding)...)
	query = strings.Replace(query, "\n\t\tWHERE id = $1 AND tenant_id = $20",
		fmt.Sprintf(",\n\t\t\tpractice = $%d, practice_reason = $%d\n\t\tWHERE id = $1 AND tenant_id = $20", len(args)-1, len(args)), 1)
	// The verification state travels with the row (a hold, a release).
	args = append(args, findingVerificationArgs(finding)...)
	query = strings.Replace(query, "\n\t\tWHERE id = $1 AND tenant_id = $20",
		fmt.Sprintf(",\n\t\t\tverification_state = $%d, hold_reasons = $%d\n\t\tWHERE id = $1 AND tenant_id = $20", len(args)-1, len(args)), 1)
	// Who set the classification travels with the row.
	origins, err := detailOriginsArg(finding)
	if err != nil {
		return err
	}
	args = append(args, origins)
	query = strings.Replace(query, "\n\t\tWHERE id = $1 AND tenant_id = $20",
		fmt.Sprintf(",\n\t\t\t%s = $%d::jsonb\n\t\tWHERE id = $1 AND tenant_id = $20", detailOriginsColumn, len(args)), 1)
	// The feed exploitation value travels with the row.
	args = append(args, findingExploitFeedArgs(finding)...)
	query = strings.Replace(query, "\n\t\tWHERE id = $1 AND tenant_id = $20",
		",\n\t\t\t"+findingExploitFeedUpdateSQL(len(args)-2)+"\n\t\tWHERE id = $1 AND tenant_id = $20", 1)
	if !strings.Contains(query, "sub_status_id = $") {
		return errors.New("finding update: the sub-status column was not bound")
	}
	// Optimistic concurrency: a copy read from storage only lands while the
	// row is still at the version it was read at (every UPDATE bumps it,
	// migration 003113), so a stale copy never puts back what another writer
	// changed. A caller that named the version it saw (an API If-Match) is
	// refused when this copy is not at that version.
	if want, ok := vulnerability.ExpectedRowVersion(ctx, finding.ID()); ok &&
		(!finding.HasRowVersion() || finding.RowVersion() != want) {
		return r.findingConflict(ctx, finding)
	}
	if finding.HasRowVersion() {
		args = append(args, finding.RowVersion())
		query = strings.Replace(query, "\n\t\tWHERE id = $1 AND tenant_id = $20",
			fmt.Sprintf("\n\t\tWHERE id = $1 AND tenant_id = $20 AND row_version = $%d", len(args)), 1)
	}
	result, err := r.db.execStatusWrite(ctx, query, args...)

	if err != nil {
		if isBountyReportViolation(err) {
			return vulnerability.ErrBountyReportExists
		}
		return fmt.Errorf("failed to update finding: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		if finding.HasRowVersion() {
			return r.findingConflict(ctx, finding)
		}
		return vulnerability.FindingNotFoundError(finding.ID())
	}
	if finding.HasRowVersion() {
		finding.RestoreRowVersion(finding.RowVersion() + 1)
	}
	r.noteTextCheck(ctx, finding, metadata)

	return nil
}

// findingConflict explains a refused versioned write: not found when the row
// is gone (or belongs to another tenant: the read is tenant-scoped, so another
// tenant's id never answers "conflict"), otherwise a conflict carrying the
// stored finding.
func (r *FindingRepository) findingConflict(ctx context.Context, finding *vulnerability.Finding) error {
	current, err := r.GetByID(ctx, finding.TenantID(), finding.ID())
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			return vulnerability.FindingNotFoundError(finding.ID())
		}
		return &vulnerability.FindingConflictError{FindingID: finding.ID()}
	}
	return &vulnerability.FindingConflictError{FindingID: finding.ID(), Current: current}
}

// Delete removes a finding by ID.
// Security: Requires tenantID to prevent cross-tenant deletion (IDOR prevention).
func (r *FindingRepository) Delete(ctx context.Context, tenantID, id shared.ID) error {
	// Security: Include tenant_id in WHERE clause to prevent cross-tenant deletion
	query := `DELETE FROM findings WHERE id = $1 AND tenant_id = $2`

	result, err := r.db.ExecContext(ctx, query, id.String(), tenantID.String())
	if err != nil {
		return fmt.Errorf("failed to delete finding: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return vulnerability.FindingNotFoundError(id)
	}

	return nil
}

// UpdateWorkItemURIs sets the work_item_uris column for a finding.
// Only modifies work_item_uris — all other fields are untouched.
func (r *FindingRepository) UpdateWorkItemURIs(ctx context.Context, tenantID, id shared.ID, uris []string) error {
	if uris == nil {
		uris = []string{}
	}
	query := `UPDATE findings SET work_item_uris = $3, updated_at = NOW()
		WHERE tenant_id = $1 AND id = $2`
	result, err := r.db.ExecContext(ctx, query, tenantID.String(), id.String(), pq.Array(uris))
	if err != nil {
		return fmt.Errorf("failed to update work item uris: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return vulnerability.FindingNotFoundError(id)
	}
	return nil
}

// StampValidationVerdict durably records the RFC-011.2 confirm-or-downgrade
// verdict on a finding: validation_outcome always, and downgraded_at only when
// downgradedAt is non-nil. A nil downgradedAt PRESERVES any existing timestamp
// (a later reproducible verdict must not erase the downgrade the metric counts).
// The finding-status transition itself rides the normal Update; this is the
// narrow side-write for the two columns the entity round-trip does not carry.
func (r *FindingRepository) StampValidationVerdict(ctx context.Context, tenantID, findingID shared.ID, verdict string, downgradedAt *time.Time) error {
	const query = `
		UPDATE findings
		   SET validation_outcome = $3,
		       downgraded_at = CASE WHEN $4::timestamptz IS NOT NULL THEN $4::timestamptz ELSE downgraded_at END,
		       updated_at = NOW()
		 WHERE tenant_id = $1 AND id = $2`
	result, err := r.db.ExecContext(ctx, query, tenantID.String(), findingID.String(), verdict, nullTime(downgradedAt))
	if err != nil {
		return fmt.Errorf("failed to stamp validation verdict: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return vulnerability.FindingNotFoundError(findingID)
	}
	return nil
}

// GetByWorkItemURI retrieves a finding that contains the given work item URI.
// Used by the Jira webhook receiver to route inbound status updates back to findings.
func (r *FindingRepository) GetByWorkItemURI(ctx context.Context, tenantID shared.ID, uri string) (*vulnerability.Finding, error) {
	query := r.selectQuery() + ` WHERE tenant_id = $1 AND $2 = ANY(work_item_uris) LIMIT 1`
	row := r.db.QueryRowContext(ctx, query, tenantID.String(), uri)
	finding, err := r.scanFinding(row, fmt.Errorf("%w: finding not found for work item URI", shared.ErrNotFound))
	if err != nil {
		return nil, fmt.Errorf("failed to get finding by work item URI: %w", err)
	}
	return finding, nil
}

// ListIDsByWorkItemURI returns the ids of every finding of the tenant linked
// to the work item URI (a ticket may track several findings), oldest first,
// at most limit. Served by the partial GIN index on work_item_uris.
func (r *FindingRepository) ListIDsByWorkItemURI(ctx context.Context, tenantID shared.ID, uri string, limit int) ([]shared.ID, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT id FROM findings WHERE tenant_id = $1 AND work_item_uris IS NOT NULL AND work_item_uris @> ARRAY[$2]::text[]
		 ORDER BY created_at, id LIMIT $3`, tenantID.String(), uri, limit)
	if err != nil {
		return nil, fmt.Errorf("list findings by work item URI: %w", err)
	}
	defer func() { _ = rows.Close() }()
	ids := make([]shared.ID, 0, 4)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan finding id: %w", err)
		}
		id, err := shared.IDFromString(raw)
		if err != nil {
			return nil, fmt.Errorf("parse finding id: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// List retrieves findings matching the filter with pagination.
func (r *FindingRepository) List(ctx context.Context, filter vulnerability.FindingFilter, opts vulnerability.FindingListOptions, page pagination.Pagination) (pagination.Result[*vulnerability.Finding], error) {
	countQuery := `SELECT COUNT(*) FROM findings`

	whereClause, args := r.buildWhereClause(filter)

	if whereClause != "" {
		countQuery += " WHERE " + whereClause
	}

	// Apply sorting. Default to CTEM priority order (P0-first, then severity,
	// then recency) so the list surfaces what to work on next — not created_at.
	orderBy := vulnerability.DefaultFindingSort
	if opts.Sort != nil && !opts.Sort.IsEmpty() {
		orderBy = opts.Sort.SQLWithDefaultAndTieBreaker(vulnerability.DefaultFindingSort, "findings.id")
	}
	baseQuery := buildFindingPageQuery(r.selectQuery(), whereClause, orderBy, page.Limit(), page.Offset())

	var total int64
	err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total)
	if err != nil {
		return pagination.Result[*vulnerability.Finding]{}, fmt.Errorf("failed to count findings: %w", err)
	}

	rows, err := r.db.QueryContext(ctx, baseQuery, args...)
	if err != nil {
		return pagination.Result[*vulnerability.Finding]{}, fmt.Errorf("failed to query findings: %w", err)
	}
	defer rows.Close()

	var findings []*vulnerability.Finding
	for rows.Next() {
		finding, err := r.scanFindingFromRows(rows)
		if err != nil {
			return pagination.Result[*vulnerability.Finding]{}, err
		}
		findings = append(findings, finding)
	}

	if err := rows.Err(); err != nil {
		return pagination.Result[*vulnerability.Finding]{}, fmt.Errorf("failed to iterate findings: %w", err)
	}

	return pagination.NewResult(findings, total, page), nil
}

// openIDsByAssetAfterSQL finds the open findings of an asset behind an id
// first, then sorts them: with ORDER BY id LIMIT directly on
// findings the planner may walk the primary key through the findings of every
// other asset. MATERIALIZED keeps it on an index that starts with the asset.
const openIDsByAssetAfterSQL = `
	WITH open_ids AS MATERIALIZED (
		SELECT id FROM findings
		 WHERE tenant_id = $1 AND asset_id = $2 AND id > $3 AND %s
	)
	SELECT id FROM open_ids ORDER BY id LIMIT $4`

// ListOpenByAssetAfter returns up to limit open findings of an asset in id
// order, starting behind the id after (the zero id: from the start). A reader
// that changes what it reads, or runs while others do, pages by position: a
// row that changes class or closes moves no other row between its pages.
// Security: Requires tenantID to prevent cross-tenant data access.
func (r *FindingRepository) ListOpenByAssetAfter(ctx context.Context, tenantID, assetID, after shared.ID, limit int) ([]*vulnerability.Finding, error) {
	return r.listByAssetAfter(ctx, vulnerability.OpenStatusSQL("status"), tenantID.String(), assetID.String(), after.String(), limit)
}

// ListUnrankedByAssetAfter is ListOpenByAssetAfter without the findings whose
// priority version is model or newer.
// Security: Requires tenantID to prevent cross-tenant data access.
func (r *FindingRepository) ListUnrankedByAssetAfter(ctx context.Context, tenantID, assetID, after shared.ID, model int64, limit int) ([]*vulnerability.Finding, error) {
	return r.listByAssetAfter(ctx, vulnerability.OpenStatusSQL("status")+` AND (priority_version IS NULL OR priority_version < $5)`,
		tenantID.String(), assetID.String(), after.String(), limit, model)
}

// listByAssetAfter reads one page of an asset's findings that match cond.
// args: tenant, asset, after, limit, then what cond uses.
func (r *FindingRepository) listByAssetAfter(ctx context.Context, cond string, args ...any) ([]*vulnerability.Finding, error) {
	ids := fmt.Sprintf(openIDsByAssetAfterSQL, cond)
	rows, err := r.db.QueryContext(ctx,
		r.selectQuery()+` WHERE findings.tenant_id = $1 AND findings.id IN (`+ids+`) ORDER BY findings.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("list open findings of an asset: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*vulnerability.Finding
	for rows.Next() {
		f, err := r.scanFindingFromRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list open findings of an asset: %w", err)
	}
	return out, nil
}

// buildFindingPageQuery builds the page query for the findings list as a
// deferred join: the filter, sort and LIMIT/OFFSET run over narrow rows in a
// subquery that yields only the page's ids, and the wide select list (≈100
// columns incl. snippet/metadata/stacks JSONB and the per-row has_data_flow
// EXISTS) is evaluated for those ids only.
//
// Selecting the wide list directly made Postgres materialize and evaluate the
// EXISTS for EVERY matching row before the top-N sort: 612ms for one page of a
// 200k-finding tenant vs 128ms deferred (no index), 0.3ms with the priority
// sort index (migration 000220).
//
// The WHERE clause is applied, unchanged, inside the subquery — tenant
// isolation and data-scope predicates filter exactly the same rows as before;
// the outer query can only return ids the subquery produced. The outer ORDER
// BY re-applies the same sort to the (≤ limit) page rows.
//
// ARRAY(...) runs the subquery once, whatever the planner expects. As a join
// (id IN (subquery)) it could run again for every finding of the table while
// the statistics are older than the data, and the page ran out of time.
func buildFindingPageQuery(selectList, whereClause, orderBy string, limit, offset int) string {
	inner := "SELECT id FROM findings"
	if whereClause != "" {
		inner += " WHERE " + whereClause
	}
	inner += " ORDER BY " + orderBy
	inner += fmt.Sprintf(" LIMIT %d OFFSET %d", limit, offset)

	return selectList + " WHERE findings.id = ANY(ARRAY(" + inner + ")) ORDER BY " + orderBy
}

// ListByVulnerabilityID retrieves findings for a vulnerability.
// Security: Requires tenantID to prevent cross-tenant data access.
func (r *FindingRepository) ListByVulnerabilityID(ctx context.Context, tenantID, vulnID shared.ID, opts vulnerability.FindingListOptions, page pagination.Pagination) (pagination.Result[*vulnerability.Finding], error) {
	filter := vulnerability.NewFindingFilter().WithTenantID(tenantID).WithVulnerabilityID(vulnID)
	return r.List(ctx, filter, opts, page)
}

// ListByComponentID retrieves findings for a component.
// Security: Requires tenantID to prevent cross-tenant data access.
func (r *FindingRepository) ListByComponentID(ctx context.Context, tenantID, compID shared.ID, opts vulnerability.FindingListOptions, page pagination.Pagination) (pagination.Result[*vulnerability.Finding], error) {
	filter := vulnerability.NewFindingFilter().WithTenantID(tenantID).WithComponentID(compID)
	return r.List(ctx, filter, opts, page)
}

// ListAffectedAssetsByVulnerabilityID returns the distinct assets affected by a CVE
// (blast-radius reverse lookup). Aggregates findings GROUP BY asset_id and joins
// against the assets table for context. Sorted by criticality, then by worst SLA
// status, then by risk_score.
func (r *FindingRepository) ListAffectedAssetsByVulnerabilityID(
	ctx context.Context,
	tenantID, vulnID shared.ID,
	includeResolved bool,
	page pagination.Pagination,
	scope *shared.DataScope,
) (pagination.Result[vulnerability.VulnerabilityAffectedAsset], error) {
	empty := pagination.NewResult([]vulnerability.VulnerabilityAffectedAsset{}, 0, page)

	// When includeResolved=false, restrict to open statuses (new/confirmed/in_progress).
	statusFilter := ""
	if !includeResolved {
		statusFilter = " AND " + vulnerability.OpenStatusSQL("f.status")
	}
	// Layer 2: $3/$4 are the data-scope user/tenant when a scope is set; the
	// pagination placeholders follow the scope arguments.
	// The rows are assets, so the scope is the asset scope (an assigned
	// finding does not show its asset); the counts and samples follow the
	// findings list's pentest member rule.
	scopeCond, args := dataScopeCond("f.asset_id", scope, []any{tenantID.String(), vulnID.String()})
	statusFilter += " AND " + scopeCond + " AND " + findingViewerCond(ctx, "f", "$1", scope)
	limitIdx, offsetIdx := len(args)+1, len(args)+2

	countQuery := `
		SELECT COUNT(DISTINCT f.asset_id)
		FROM findings f
		WHERE f.tenant_id = $1 AND f.vulnerability_id = $2` + statusFilter

	listQuery := `
		WITH agg AS (
			SELECT
				f.asset_id,
				COUNT(*) AS finding_count,
				COUNT(*) FILTER (WHERE ` + vulnerability.OpenStatusSQL("f.status") + `) AS open_count,
				MIN(CASE f.severity
					WHEN 'critical' THEN 1
					WHEN 'high'     THEN 2
					WHEN 'medium'   THEN 3
					WHEN 'low'      THEN 4
					WHEN 'info'     THEN 5
					ELSE 6 END) AS sev_rank,
				MIN(CASE ` + vulnerability.SLAStatusSQL("f.") + `
					WHEN 'exceeded' THEN 1
					WHEN 'overdue'  THEN 2
					WHEN 'warning'  THEN 3
					WHEN 'on_track' THEN 4
					ELSE 5 END) AS sla_rank,
				MIN(f.first_detected_at) AS first_detected_at,
				MAX(f.last_seen_at)      AS last_seen_at,
				(ARRAY_AGG(f.id ORDER BY f.last_seen_at DESC))[1]     AS sample_finding_id,
				(ARRAY_AGG(f.status ORDER BY f.last_seen_at DESC))[1] AS sample_finding_status
			FROM findings f
			WHERE f.tenant_id = $1 AND f.vulnerability_id = $2` + statusFilter + `
			GROUP BY f.asset_id
		)
		SELECT
			a.id, a.name, a.asset_type, a.criticality, a.status, a.exposure,
			a.risk_score, ` + asset.InternetFacingSQL("a") + `,
			agg.finding_count, agg.open_count,
			(ARRAY['critical','high','medium','low','info','none']::text[])[LEAST(agg.sev_rank, 6)] AS highest_severity,
			(ARRAY['exceeded','overdue','warning','on_track','not_applicable']::text[])[LEAST(agg.sla_rank, 5)] AS worst_sla_status,
			agg.first_detected_at, agg.last_seen_at,
			agg.sample_finding_id, agg.sample_finding_status
		FROM agg
		JOIN assets a ON a.id = agg.asset_id
		ORDER BY
			CASE a.criticality
				WHEN 'critical' THEN 1
				WHEN 'high'     THEN 2
				WHEN 'medium'   THEN 3
				WHEN 'low'      THEN 4
				ELSE 5
			END,
			agg.sla_rank ASC,
			a.risk_score DESC,
			a.name ASC
		LIMIT $` + strconv.Itoa(limitIdx) + ` OFFSET $` + strconv.Itoa(offsetIdx)

	var total int64
	if err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total); err != nil {
		return empty, fmt.Errorf("failed to count affected assets: %w", err)
	}
	if total == 0 {
		return empty, nil
	}

	rows, err := r.db.QueryContext(ctx, listQuery, append(args, page.Limit(), page.Offset())...)
	if err != nil {
		return empty, fmt.Errorf("failed to list affected assets: %w", err)
	}
	defer rows.Close()

	out := make([]vulnerability.VulnerabilityAffectedAsset, 0, capHint(page.Limit()))
	for rows.Next() {
		var a vulnerability.VulnerabilityAffectedAsset
		if err := rows.Scan(
			&a.AssetID, &a.AssetName, &a.AssetType, &a.Criticality, &a.AssetStatus, &a.Exposure,
			&a.RiskScore, &a.IsInternetExposed,
			&a.FindingCount, &a.OpenFindingCount,
			&a.HighestSeverity, &a.WorstSLAStatus,
			&a.FirstDetectedAt, &a.LastSeenAt,
			&a.SampleFindingID, &a.SampleFindingStatus,
		); err != nil {
			return empty, fmt.Errorf("failed to scan affected asset row: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return empty, fmt.Errorf("rows iteration error: %w", err)
	}

	return pagination.NewResult(out, total, page), nil
}

// Count returns the count of findings matching the filter.
func (r *FindingRepository) Count(ctx context.Context, filter vulnerability.FindingFilter) (int64, error) {
	query := `SELECT COUNT(*) FROM findings`

	whereClause, args := r.buildWhereClause(filter)
	if whereClause != "" {
		query += " WHERE " + whereClause
	}

	var count int64
	err := r.db.QueryRowContext(ctx, query, args...).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count findings: %w", err)
	}

	return count, nil
}

// GetByFingerprint retrieves a finding by fingerprint.
func (r *FindingRepository) GetByFingerprint(ctx context.Context, tenantID shared.ID, fingerprint string) (*vulnerability.Finding, error) {
	query := r.selectQuery() + " WHERE tenant_id = $1 AND fingerprint = $2"
	row := r.db.QueryRowContext(ctx, query, tenantID.String(), fingerprint)
	return r.scanFinding(row, vulnerability.FindingNotFoundError(shared.ID{}))
}

// ExistsByFingerprint checks if a finding with the given fingerprint exists.
func (r *FindingRepository) ExistsByFingerprint(ctx context.Context, tenantID shared.ID, fingerprint string) (bool, error) {
	query := `SELECT EXISTS(SELECT 1 FROM findings WHERE tenant_id = $1 AND fingerprint = $2)`

	var exists bool
	err := r.db.QueryRowContext(ctx, query, tenantID.String(), fingerprint).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("failed to check finding existence: %w", err)
	}

	return exists, nil
}

// ListOpenFindingAssetIDs returns the distinct assets that have at least one
// open (not closed) finding in the tenant, in one query. The whole-tenant
// reclassification sweep uses it instead of paging every open finding.
func (r *FindingRepository) ListOpenFindingAssetIDs(ctx context.Context, tenantID shared.ID) ([]shared.ID, error) {
	closed := vulnerability.ClosedFindingStatuses()
	statuses := make([]string, len(closed))
	for i, st := range closed {
		statuses[i] = string(st)
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT asset_id FROM findings
		WHERE tenant_id = $1 AND asset_id IS NOT NULL AND status <> ALL($2::text[])`,
		tenantID.String(), pq.Array(statuses))
	if err != nil {
		return nil, fmt.Errorf("list open finding assets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []shared.ID
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan asset id: %w", err)
		}
		id, err := shared.IDFromString(raw)
		if err != nil {
			return nil, fmt.Errorf("parse asset id: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// StoredFindingStates returns, for each fingerprint the tenant holds a
// finding under, whether that finding is branch-only and whether it is
// resolved (the SAST twin snippet guard of ingest). Tenant scoped; one
// array parameter, served by the (tenant_id, fingerprint) unique index.
func (r *FindingRepository) StoredFindingStates(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]vulnerability.StoredKeyState, error) {
	out := make(map[string]vulnerability.StoredKeyState, len(fingerprints))
	if len(fingerprints) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT fingerprint, branch_only, status = 'resolved'
		FROM findings
		WHERE tenant_id = $1 AND fingerprint = ANY($2::text[])`, tenantID.String(), pq.Array(fingerprints))
	if err != nil {
		return nil, fmt.Errorf("read stored finding states: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			fp string
			st vulnerability.StoredKeyState
		)
		if err := rows.Scan(&fp, &st.BranchOnly, &st.Resolved); err != nil {
			return nil, fmt.Errorf("scan stored finding state: %w", err)
		}
		out[fp] = st
	}
	return out, rows.Err()
}

// CheckFingerprintsExist checks which fingerprints already exist in the database.
// Returns a map of fingerprint -> exists boolean.
func (r *FindingRepository) CheckFingerprintsExist(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]bool, error) {
	if len(fingerprints) == 0 {
		return map[string]bool{}, nil
	}

	// Initialize result with all fingerprints as non-existent
	result := make(map[string]bool, len(fingerprints))
	for _, fp := range fingerprints {
		result[fp] = false
	}

	// One array parameter, not one placeholder per key: a report may carry
	// up to 100k findings, past PostgreSQL's 65535 bind-parameter limit.
	query := `
		SELECT fingerprint
		FROM findings
		WHERE tenant_id = $1 AND fingerprint = ANY($2::text[])
	`
	args := []any{tenantID.String(), pq.Array(fingerprints)}

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to check fingerprints: %w", err)
	}
	defer rows.Close()

	// Mark existing fingerprints
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			return nil, fmt.Errorf("failed to scan fingerprint: %w", err)
		}
		result[fp] = true
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating fingerprints: %w", err)
	}

	return result, nil
}

// UpsertBranchOccurrences records per-branch observations for findings matched by
// (tenant_id, fingerprint). It is a single set-based upsert over parallel arrays:
// a new occurrence is inserted, or an existing (finding, branch) row is bumped
// (last_seen + commit) and reopened if it had been auto-resolved. Findings whose
// fingerprint is not (yet) persisted simply match nothing — harmless.
func (r *FindingRepository) UpsertBranchOccurrences(ctx context.Context, tenantID shared.ID, items []vulnerability.BranchOccurrenceUpsert) error {
	if len(items) == 0 {
		return nil
	}
	// A report can carry one finding twice; the statement cannot update one
	// (finding, branch) row twice, and the duplicate used to drop every
	// occurrence of the report. The last sighting wins (latest commit).
	items = dedupeLastWins(items, branchOccurrenceKey)
	// Concurrent uploads of one repository upsert the same (finding, branch)
	// rows: every writer takes them in one order, (fingerprint, branch) in
	// byte order, matching the global lock order of findings rows
	// (finding_lock_order.go), and the statement inserts in that order.
	items = slices.Clone(items)
	slices.SortStableFunc(items, func(a, b vulnerability.BranchOccurrenceUpsert) int {
		return strings.Compare(branchOccurrenceKey(a), branchOccurrenceKey(b))
	})

	fingerprints := make([]string, len(items))
	branchIDs := make([]string, len(items))
	scanIDs := make([]string, len(items))
	commits := make([]string, len(items))
	for i, it := range items {
		fingerprints[i] = it.Fingerprint
		branchIDs[i] = it.BranchID.String()
		scanIDs[i] = it.ScanID
		commits[i] = it.CommitSHA
	}

	// gen_random_uuid() for the PK; the JOIN to findings resolves the canonical
	// finding row by fingerprint, and the JOIN to repository_branches both
	// validates the branch exists and supplies the denormalized repository_id.
	// A sighting of a CI run that a newer run of the branch follows
	// (ci_run_order.go) comes in as auto_fixed: it opens nothing again and is
	// not the last commit. Nothing is recorded for a closed finding that the
	// newer run never saw on the branch.
	ctes, status, skip := "", "'open'", ""
	args := []any{tenantID.String(), pq.Array(fingerprints), pq.Array(branchIDs), pq.Array(scanIDs), pq.Array(commits), oldReportTime(ctx)}
	if run := items[0].CIRunID; !run.IsZero() {
		const known = `EXISTS (SELECT 1 FROM finding_branch_occurrences ko WHERE ko.finding_id = f.id AND ko.branch_id = b.id)`
		ctes = "WITH " + newerScansCTE("$7")
		status = "CASE WHEN " + known + " AND " + scannedNewerSQL("f") + " THEN 'auto_fixed' ELSE 'open' END"
		skip = "WHERE NOT (f.status = 'resolved' AND " + scannedNewerSQL("f") + " AND NOT " + known + ")"
		args = append(args, run.String())
	}
	// A report that failed and ran again later never undoes what a newer scan
	// recorded for the branch: its sighting, or that the finding is gone.
	const later = `($6::timestamptz IS NOT NULL AND finding_branch_occurrences.last_seen_at > $6
		AND finding_branch_occurrences.last_seen_scan_id IS DISTINCT FROM EXCLUDED.last_seen_scan_id)`
	const fixedSince = `($6::timestamptz IS NOT NULL AND finding_branch_occurrences.updated_at > $6)`
	query := ctes + `
		INSERT INTO finding_branch_occurrences (
			tenant_id, finding_id, branch_id, repository_id, status,
			first_seen_scan_id, first_commit_sha, last_seen_scan_id, last_commit_sha, first_seen_at, last_seen_at
		)
		SELECT f.tenant_id, f.id, b.id, b.repository_id, ` + status + `,
			NULLIF(inp.scan_id, ''), NULLIF(inp.commit_sha, ''),
			NULLIF(inp.scan_id, ''), NULLIF(inp.commit_sha, ''), COALESCE($6::timestamptz, NOW()), COALESCE($6::timestamptz, NOW())
		FROM unnest($2::text[], $3::uuid[], $4::text[], $5::text[])
			AS inp(fingerprint, branch_id, scan_id, commit_sha)
		JOIN findings f ON f.tenant_id = $1 AND f.fingerprint = inp.fingerprint
		JOIN repository_branches b ON b.id = inp.branch_id
		` + skip + `
		ORDER BY inp.fingerprint COLLATE "C", inp.branch_id::text COLLATE "C"
		ON CONFLICT (finding_id, branch_id) DO UPDATE SET
			last_seen_at = GREATEST(finding_branch_occurrences.last_seen_at, EXCLUDED.last_seen_at),
			last_seen_scan_id = CASE WHEN ` + later + ` THEN finding_branch_occurrences.last_seen_scan_id
			                         ELSE EXCLUDED.last_seen_scan_id END,
			last_commit_sha = CASE WHEN EXCLUDED.status = 'open' AND NOT ` + later + ` THEN EXCLUDED.last_commit_sha
			                       ELSE finding_branch_occurrences.last_commit_sha END,
			status = CASE WHEN finding_branch_occurrences.status = 'auto_fixed' AND EXCLUDED.status = 'open' AND NOT ` + fixedSince + `
			              THEN 'open' ELSE finding_branch_occurrences.status END,
			updated_at = NOW()
	`

	err := retryWriteConflict(ctx, func() error {
		_, execErr := r.db.ExecContext(ctx, query, args...)
		return execErr
	})
	if err != nil {
		return fmt.Errorf("failed to upsert branch occurrences: %w", err)
	}
	return nil
}

// branchOccurrenceKey is the conflict key of finding_branch_occurrences as the
// batch knows it: one finding (by fingerprint) on one branch.
func branchOccurrenceKey(it vulnerability.BranchOccurrenceUpsert) string {
	return it.Fingerprint + "\x1f" + it.BranchID.String()
}

// BackfillFindingBranches gives existing findings the branch a scan saw them
// on. Findings are matched by (tenant_id, fingerprint) and the branch must
// belong to the finding's own repository asset. Two cases are updated:
//
//   - the finding has no branch (first ingested without branch info, or
//     before branch tracking worked): it takes the scanned branch;
//   - the scanned branch is the repository's default branch (as recorded in
//     the database, never as claimed by the report) and the finding sits on
//     another branch: it moves to the default branch.
//
// Default-branch auto-resolve joins findings to the default branch, so without
// this a finding that first appeared without a branch, or on a feature branch,
// could never be auto-resolved however many default-branch scans followed.
// A feature-branch scan never moves a finding that already has a branch.
func (r *FindingRepository) BackfillFindingBranches(ctx context.Context, tenantID shared.ID, items []vulnerability.BranchOccurrenceUpsert) (int64, error) {
	if len(items) == 0 {
		return 0, nil
	}
	items = dedupeLastWins(items, branchOccurrenceKey)

	fingerprints := make([]string, len(items))
	branchIDs := make([]string, len(items))
	for i, it := range items {
		fingerprints[i] = it.Fingerprint
		branchIDs[i] = it.BranchID.String()
	}

	// The rows to move are locked first in the global order
	// (finding_lock_order.go); the update rechecks the same condition.
	const moves = `f.tenant_id = $1
			AND f.fingerprint = inp.fingerprint
			AND b.repository_id = f.asset_id
			AND (f.branch_id IS NULL OR (b.is_default AND f.branch_id <> b.id))`
	const input = `unnest($2::text[], $3::uuid[]) AS inp(fingerprint, branch_id)
		JOIN repository_branches b ON b.id = inp.branch_id`
	query := `
		WITH ` + findingLockCTE("findings f, "+input, moves) + `
		UPDATE findings f
		SET branch_id = b.id, updated_at = NOW()
		FROM locked l, ` + input + `
		WHERE f.id = l.locked_id AND ` + moves

	var res sql.Result
	err := retryWriteConflict(ctx, func() error {
		var execErr error
		res, execErr = r.db.ExecContext(ctx, query, tenantID.String(), pq.Array(fingerprints), pq.Array(branchIDs))
		return execErr
	})
	if err != nil {
		return 0, fmt.Errorf("failed to backfill finding branches: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// AutoResolveStaleBranchOccurrences marks open occurrences on a branch as
// auto_fixed when the current full scan (scanID, scoped to toolName via the
// parent finding) no longer reported them. "Not reported" is detected by the
// occurrence's last_seen_scan_id NOT matching the current scan id — every
// occurrence seen in this scan was just bumped to scanID by
// UpsertBranchOccurrences. Tool scoping prevents a scan from one tool resolving
// another tool's occurrences on the same branch.
func (r *FindingRepository) AutoResolveStaleBranchOccurrences(ctx context.Context, tenantID, branchID shared.ID, toolName, scanID string) (int64, error) {
	ids, err := r.AutoFixStaleBranchOccurrences(ctx, tenantID, branchID, toolName, scanID)
	return int64(len(ids)), err
}

// BranchCountsAsExposure reports whether a branch of the tenant counts: the
// default branch or a protected one (protection comes from the code host or
// an administrator). A branch type guessed from the
// name (main, release/...) never counts: anyone who can push can create
// "release/x". Unlike branch_counts_as_exposure it does not count every
// branch of a repository whose default branch is unknown.
func (r *FindingRepository) BranchCountsAsExposure(ctx context.Context, tenantID, branchID shared.ID) (bool, error) {
	var ok bool
	err := r.db.QueryRowContext(ctx, `SELECT b.is_default OR b.is_protected
		FROM repository_branches b JOIN assets a ON a.id = b.repository_id
		WHERE b.id = $2 AND a.tenant_id = $1`, tenantID.String(), branchID.String()).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return ok, err
}

// BranchMayBeBaseline reports whether the CI gate may compare a run with the
// branch: the default branch or one that an administrator or the code host's
// own list marked protected. A mark that only a CI token gave never changes
// what a run is compared with.
func (r *FindingRepository) BranchMayBeBaseline(ctx context.Context, tenantID, branchID shared.ID) (bool, error) {
	var ok bool
	err := r.db.QueryRowContext(ctx, `SELECT b.is_default OR (b.is_protected AND b.protected_source IS DISTINCT FROM 'claim')
		FROM repository_branches b JOIN assets a ON a.id = b.repository_id
		WHERE b.id = $2 AND a.tenant_id = $1`, tenantID.String(), branchID.String()).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return ok, err
}

// FingerprintsOpenOnBranch returns the subset of fingerprints that currently
// have an OPEN occurrence on the given branch (tenant-scoped). Used to compute
// "new vs base branch" for PR/MR scans.
func (r *FindingRepository) FingerprintsOpenOnBranch(ctx context.Context, tenantID, branchID shared.ID, fingerprints []string) ([]string, error) {
	if len(fingerprints) == 0 {
		return nil, nil
	}
	const query = `
		SELECT DISTINCT f.fingerprint
		FROM finding_branch_occurrences o
		JOIN findings f ON f.id = o.finding_id
		WHERE o.tenant_id = $1
		  AND o.branch_id = $2
		  AND o.status = 'open'
		  AND f.fingerprint = ANY($3)
	`
	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), branchID.String(), pq.Array(fingerprints))
	if err != nil {
		return nil, fmt.Errorf("failed to query fingerprints open on branch: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]string, 0, len(fingerprints))
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			return nil, fmt.Errorf("scan fingerprint: %w", err)
		}
		out = append(out, fp)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate fingerprints: %w", err)
	}
	return out, nil
}

// UpdateStatusBatch updates the status of multiple findings.
// Security: Requires tenantID to prevent cross-tenant status modification.
//
// A move to resolved must name how the finding was verified (closure), so
// every closure carries its evidence class; a closed status stores the
// closure reason (its default when empty), and an open status clears both,
// so a reopened or dispositioned finding never keeps a stale "fixed" claim.
func (r *FindingRepository) UpdateStatusBatch(ctx context.Context, tenantID shared.ID, ids []shared.ID, status vulnerability.FindingStatus, resolution string, resolvedBy *shared.ID, closure vulnerability.Closure) error {
	// Read-only AI assistance never writes (docs/architecture/ai-analysis.md).
	if err := aianalysis.RefuseAssist(ctx); err != nil {
		return err
	}
	_, err := r.updateStatusBatch(ctx, tenantID, ids, status, resolution, resolvedBy, closure, nil, nil)
	return err
}

var _ vulnerability.FixClaimBatchWriter = (*FindingRepository)(nil)

// UpdateStatusBatchFrom is UpdateStatusBatch limited to findings whose current
// status is one of from (a subset of the lifecycle's predecessors of status):
// a finding that moved to another status since the caller read it, for
// example to an approved false positive, is left alone.
func (r *FindingRepository) UpdateStatusBatchFrom(ctx context.Context, tenantID shared.ID, ids []shared.ID, from []vulnerability.FindingStatus, status vulnerability.FindingStatus, resolution string, resolvedBy *shared.ID, closure vulnerability.Closure) error {
	// Read-only AI assistance never writes (docs/architecture/ai-analysis.md).
	if err := aianalysis.RefuseAssist(ctx); err != nil {
		return err
	}
	allowed := vulnerability.UserFromStatuses(status)
	for _, f := range from {
		if !slices.Contains(allowed, f) {
			return fmt.Errorf("%w: %s is not a predecessor of %s", shared.ErrValidation, f, status)
		}
	}
	if len(from) == 0 {
		return fmt.Errorf("%w: no source status given", shared.ErrValidation)
	}
	_, err := r.updateStatusBatch(ctx, tenantID, ids, status, resolution, resolvedBy, closure, nil, from)
	return err
}

var _ vulnerability.StatusMoveWriter = (*FindingRepository)(nil)

// MoveStatusBatch is UpdateStatusBatchFrom (from empty: every lifecycle
// predecessor of status) that returns the findings the write moved, so the
// caller runs the side effects of a status change only for those.
func (r *FindingRepository) MoveStatusBatch(ctx context.Context, tenantID shared.ID, ids []shared.ID, from []vulnerability.FindingStatus, status vulnerability.FindingStatus, resolution string, resolvedBy *shared.ID, closure vulnerability.Closure) ([]shared.ID, error) {
	allowed := vulnerability.UserFromStatuses(status)
	for _, f := range from {
		if !slices.Contains(allowed, f) {
			return nil, fmt.Errorf("%w: %s is not a predecessor of %s", shared.ErrValidation, f, status)
		}
	}
	return r.updateStatusBatch(ctx, tenantID, ids, status, resolution, resolvedBy, closure, nil, from)
}

// AcceptUntil moves one finding to accepted, for reason, with the end of its
// acceptance in the same statement. Leaving accepted later clears the end
// (database trigger trg_findings_clear_acceptance_expiry).
func (r *FindingRepository) AcceptUntil(ctx context.Context, tenantID, id shared.ID, until time.Time, acceptedBy *shared.ID, reason vulnerability.ClosureReason) error {
	_, err := r.updateStatusBatch(ctx, tenantID, []shared.ID{id}, vulnerability.FindingStatusAccepted, "", acceptedBy,
		vulnerability.Closure{Reason: reason}, &until, nil)
	return err
}

// updateStatusBatch runs the guarded status write and returns the ids of the
// findings it moved.
func (r *FindingRepository) updateStatusBatch(ctx context.Context, tenantID shared.ID, ids []shared.ID, status vulnerability.FindingStatus, resolution string, resolvedBy *shared.ID, closure vulnerability.Closure, acceptanceEnd *time.Time, from []vulnerability.FindingStatus) ([]shared.ID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	query, args, err := statusWriteSQL(tenantID, ids, status, resolution, resolvedBy, closure, acceptanceEnd, from)
	if err != nil {
		return nil, err
	}
	if rep := vulnerability.TaskReporterOf(ctx); rep != nil {
		query, args = limitToTaskReporter(query, args, ids, *rep)
	}
	var moved []shared.ID
	err = retryWriteConflict(ctx, func() error {
		var txErr error
		moved, txErr = r.db.queryStatusWriteIDs(ctx, ids, query+" RETURNING f.id", args...)
		return txErr
	})
	if err != nil {
		return nil, fmt.Errorf("failed to update findings status: %w", err)
	}
	return moved, nil
}

// statusWriteSQL builds the status write of updateStatusBatch, so a caller
// that writes the status inside its own transaction (an approved request)
// runs the same statement.
func statusWriteSQL(tenantID shared.ID, ids []shared.ID, status vulnerability.FindingStatus, resolution string, resolvedBy *shared.ID, closure vulnerability.Closure, acceptanceEnd *time.Time, from []vulnerability.FindingStatus) (string, []any, error) {
	reasonArg, verificationArg, err := closureArgs(status, closure)
	if err != nil {
		return "", nil, err
	}

	// Security: tenant_id is first parameter for isolation. $7 holds the
	// statuses a person may move a finding from to status (the lifecycle), so
	// a finding that changed since the caller checked it is left alone.
	placeholders := make([]string, len(ids))
	args := []any{tenantID.String(), status.String(), nullString(resolution), nullID(resolvedBy), reasonArg, verificationArg,
		pq.Array(statusStrings(fromOrLifecycle(status, from)))}

	for i, id := range ids {
		placeholders[i] = fmt.Sprintf("$%d", i+8)
		args = append(args, id.String())
	}

	var resolvedClause string
	if status.IsClosed() {
		resolvedClause = ", resolved_at = NOW()"
	} else {
		resolvedClause = ", resolved_at = NULL"
	}
	if acceptanceEnd != nil {
		args = append(args, *acceptanceEnd)
		resolvedClause += fmt.Sprintf(", acceptance_expires_at = $%d", len(args))
	}

	// Security: Include tenant_id in WHERE clause
	// Security: Exclude pentest findings — they must be managed via the pentest module
	// The rows are locked first in the global order of findings rows
	// (finding_lock_order.go), so a bulk move never deadlocks with an ingest
	// writing the same findings; the update rechecks the condition.
	movable := fmt.Sprintf(`f.tenant_id = $1 AND f.source != 'pentest' AND f.status = ANY($7) AND f.id IN (%s)`,
		strings.Join(placeholders, ", "))
	query := fmt.Sprintf(`
		WITH %s
		UPDATE findings f
		SET status = $2, resolution = $3, resolved_by = $4, closure_reason = $5, verification = $6%s, updated_at = NOW()
		FROM locked l
		WHERE f.id = l.locked_id AND %s
	`, findingLockCTE("findings f", movable), resolvedClause, movable)

	return query, args, nil
}

// limitToTaskReporter narrows a status write of statusWriteSQL to a task
// reporter: only current primary findings of a live task, and only while the
// person is its assignee or a member of its active team (the condition of
// filterspec.TaskOwnerFindingSQL). rep.TaskID narrows it to one task. The
// rows that give the right are locked for the transaction, so a
// reassignment, a finding leaving the task, a close or a removal from the
// team waits for the write or is seen by it. $1 is the tenant.
func limitToTaskReporter(query string, args []any, ids []shared.ID, rep vulnerability.TaskReporter) (string, []any) {
	args = append(args, rep.UserID.String(), pq.Array(uuidStrings(ids)))
	user, named := fmt.Sprintf("$%d", len(args)-1), fmt.Sprintf("$%d", len(args))
	live := `m.tenant_id = $1 AND m.finding_id = ANY(` + named + `::uuid[]) AND m.left_at IS NULL AND m.role = 'primary'
			  AND t.state IN ('open', 'in_progress', 'verifying', 'on_hold') AND principal_is_active($1, ` + user + `)`
	if !rep.TaskID.IsZero() {
		args = append(args, rep.TaskID.String())
		live += fmt.Sprintf(" AND t.id = $%d", len(args))
	}
	ctes := `
		WITH reporter_direct AS (
			SELECT m.finding_id FROM remediation_task_members m
			JOIN remediation_tasks t ON t.tenant_id = m.tenant_id AND t.id = m.task_id
			WHERE ` + live + ` AND t.assignee_user_id = ` + user + `
			FOR SHARE OF m, t
		), reporter_team AS (
			SELECT m.finding_id FROM remediation_task_members m
			JOIN remediation_tasks t ON t.tenant_id = m.tenant_id AND t.id = m.task_id
			JOIN groups g ON g.id = t.assignee_group_id AND g.tenant_id = t.tenant_id AND g.is_active
			JOIN group_members gm ON gm.group_id = g.id AND gm.user_id = ` + user + `
				AND (gm.expires_at IS NULL OR gm.expires_at > now())
			WHERE ` + live + `
			FOR SHARE OF m, t, g, gm
		), `
	query = strings.Replace(query, "WITH ", ctes, 1)
	return query + `
		AND f.id IN (SELECT finding_id FROM reporter_direct UNION SELECT finding_id FROM reporter_team)
	`, args
}

// ClaimFix writes a person's fix claim in one transaction: a confirmed
// finding is started and then fix_applied, an in_progress one is fix_applied,
// a new one is left new. All steps and their timeline entries commit
// together, or none. It returns the findings that reached fix_applied. Each step writes only findings in its exact
// predecessor statuses, so a finding closed meanwhile is left as it is. The
// timeline entries are those of the transition ctx carries
// (vulnerability.WithStatusTransition), and a task reporter in ctx limits
// every step to the reporter's tasks.
func (r *FindingRepository) ClaimFix(ctx context.Context, tenantID shared.ID, ids []shared.ID, note string, actorID *shared.ID) ([]shared.ID, error) {
	// Read-only AI assistance never writes (docs/architecture/ai-analysis.md).
	if err := aianalysis.RefuseAssist(ctx); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if _, ok := vulnerability.StatusTransitionFrom(ctx); !ok {
		return nil, fmt.Errorf("%w: a fix claim names who made it", shared.ErrValidation)
	}
	var moved []shared.ID
	err := retryWriteConflict(ctx, func() error {
		return r.db.Transaction(ctx, func(tx *sql.Tx) error {
			if err := markStatusWriteTx(ctx, tx); err != nil {
				return err
			}
			if err := recordAIChange(ctx, tx, func() (err error) {
				moved, err = claimFixSteps(ctx, tx, tenantID, ids, note, actorID)
				return err
			}); err != nil {
				return err
			}
			return enqueueContextJobsForTx(ctx, tx, ids, moved)
		})
	})
	if err != nil {
		return nil, fmt.Errorf("failed to mark findings fix applied: %w", err)
	}
	return moved, nil
}

func claimFixSteps(ctx context.Context, tx *sql.Tx, tenantID shared.ID, ids []shared.ID, note string, actorID *shared.ID) (moved []shared.ID, err error) {
	for _, step := range vulnerability.FixClaimSteps() {
		// A person's claim never confirms a finding.
		if step == vulnerability.FindingStatusConfirmed {
			continue
		}
		resolution := ""
		if step == vulnerability.FindingStatusFixApplied {
			resolution = note
		}
		query, args, err := statusWriteSQL(tenantID, ids, step, resolution, actorID, vulnerability.Closure{}, nil,
			vulnerability.FixClaimStepFrom(step))
		if err != nil {
			return nil, err
		}
		if rep := vulnerability.TaskReporterOf(ctx); rep != nil {
			query, args = limitToTaskReporter(query, args, ids, *rep)
		}
		if moved, err = scanWrittenIDs(ctx, tx, query+" RETURNING f.id", args...); err != nil {
			return nil, err
		}
	}
	// The last step is fix_applied.
	return moved, nil
}

// fromOrLifecycle is the from-statuses a status write accepts: the caller's
// explicit list, else every lifecycle predecessor of status.
func fromOrLifecycle(status vulnerability.FindingStatus, from []vulnerability.FindingStatus) []vulnerability.FindingStatus {
	if len(from) > 0 {
		return from
	}
	return vulnerability.UserFromStatuses(status)
}

// closureArgs are the closure_reason and verification values a status write
// stores: NULL for an open status; for a closed one the reason (its default
// when empty) and the verification, which a resolve must name.
func closureArgs(status vulnerability.FindingStatus, c vulnerability.Closure) (reason, verification any, err error) {
	if !status.IsClosed() {
		return nil, nil, nil
	}
	if status == vulnerability.FindingStatusResolved && c.Verification == "" {
		return nil, nil, fmt.Errorf("%w: resolving a finding needs a verification", shared.ErrValidation)
	}
	n, err := vulnerability.NormalizeClosure(status, c)
	if err != nil {
		return nil, nil, err
	}
	return n.Reason.String(), nullString(n.Verification.String()), nil
}

// DeleteByScanID removes all findings for a scan.
func (r *FindingRepository) DeleteByScanID(ctx context.Context, tenantID shared.ID, scanID string) error {
	query := `DELETE FROM findings WHERE tenant_id = $1 AND scan_id = $2`

	_, err := r.db.ExecContext(ctx, query, tenantID.String(), scanID)
	if err != nil {
		return fmt.Errorf("failed to delete findings: %w", err)
	}

	return nil
}

// UpdateScanIDBatchByFingerprints updates scan metadata for existing findings by their fingerprints.
// This preserves user-set status (false_positive, accepted, etc.) while updating scan tracking.
// A sighting counts one even when its enrichment lost the race to another writer, so concurrent sightings are never dropped from occurrence_count.
// Returns the count of updated findings.
func (r *FindingRepository) UpdateScanIDBatchByFingerprints(ctx context.Context, tenantID shared.ID, fingerprints []string, scanID, toolName string) (int64, error) {
	if len(fingerprints) == 0 {
		return 0, nil
	}

	// Note: Status is intentionally NOT updated to preserve user-set values (false_positive, accepted, etc.)
	// The rows are locked first in the global order (finding_lock_order.go),
	// so concurrent sightings of the same findings queue instead of
	// deadlocking; a conflict that still happens runs the statement again.
	query := `
		WITH ` + findingLockCTE("findings f", "f.tenant_id = $2 AND f.fingerprint = ANY($3)") + `
		UPDATE findings f
		SET scan_id = CASE WHEN ` + seenLaterSQL("f", "$5") + ` THEN f.scan_id ELSE COALESCE(NULLIF($1, ''), f.scan_id) END,
			updated_at = NOW(), last_seen_at = GREATEST(f.last_seen_at, COALESCE($5::timestamptz, NOW())), observation_state = 'present',
			occurrence_count = f.occurrence_count + 1,` + decisionSightingSetSQL("f") + `,
			last_seen_tool = CASE WHEN ` + seenLaterSQL("f", "$5") + ` THEN f.last_seen_tool ELSE COALESCE(NULLIF($4, ''), f.last_seen_tool) END
		FROM locked l
		WHERE f.id = l.locked_id AND f.tenant_id = $2
	`

	var result sql.Result
	err := retryWriteConflict(ctx, func() error {
		var execErr error
		result, execErr = r.db.ExecContext(ctx, query, scanID, tenantID.String(), pq.Array(fingerprints), toolName, oldReportTime(ctx))
		return execErr
	})
	if err != nil {
		return 0, fmt.Errorf("failed to update findings scan_id: %w", err)
	}

	return result.RowsAffected()
}

// UpdateSnippetBatchByFingerprints updates snippet for findings that have invalid snippets
// ("requires login" or empty). Only updates if new snippet is valid and non-empty.
// snippets is a map of fingerprint -> new snippet
func (r *FindingRepository) UpdateSnippetBatchByFingerprints(ctx context.Context, tenantID shared.ID, snippets map[string]string) (int64, error) {
	if len(snippets) == 0 {
		return 0, nil
	}

	// Build batch update using CASE WHEN for efficiency
	// Only update if:
	// 1. Current snippet is NULL, empty, or "requires login"
	// 2. New snippet is valid (non-empty and not "requires login")
	var totalUpdated int64

	// Process in batches to avoid query size limits
	const batchSize = 100
	fingerprints := make([]string, 0, len(snippets))
	for fp := range snippets {
		fingerprints = append(fingerprints, fp)
	}
	// The global lock order of findings rows (finding_lock_order.go), across
	// the batches and inside each.
	sort.Strings(fingerprints)

	for i := 0; i < len(fingerprints); i += batchSize {
		end := i + batchSize
		if end > len(fingerprints) {
			end = len(fingerprints)
		}
		batch := fingerprints[i:end]

		// Build CASE statement for batch update
		var caseBuilder strings.Builder
		caseBuilder.WriteString("CASE f.fingerprint ")
		args := []interface{}{tenantID.String()}
		argIdx := 2

		validFingerprints := make([]string, 0, len(batch))
		for _, fp := range batch {
			snippet := snippets[fp]
			// Skip if new snippet is invalid
			if snippet == "" || snippet == "requires login" {
				continue
			}
			validFingerprints = append(validFingerprints, fp)
			caseBuilder.WriteString(fmt.Sprintf("WHEN $%d THEN $%d ", argIdx, argIdx+1))
			args = append(args, fp, snippet)
			argIdx += 2
		}

		if len(validFingerprints) == 0 {
			continue
		}

		caseBuilder.WriteString("END")
		args = append(args, pq.Array(validFingerprints))

		const needsSnippet = `(f.snippet IS NULL OR f.snippet = '' OR f.snippet = 'requires login')`
		query := fmt.Sprintf(`
			WITH %s
			UPDATE findings f
			SET snippet = %s, updated_at = NOW()
			FROM locked l
			WHERE f.id = l.locked_id AND f.tenant_id = $1 AND %s
		`, findingLockCTE("findings f", fmt.Sprintf("f.tenant_id = $1 AND f.fingerprint = ANY($%d) AND %s", argIdx, needsSnippet)),
			caseBuilder.String(), needsSnippet)

		var result sql.Result
		err := retryWriteConflict(ctx, func() error {
			var execErr error
			result, execErr = r.db.ExecContext(ctx, query, args...)
			return execErr
		})
		if err != nil {
			return totalUpdated, fmt.Errorf("failed to update snippets: %w", err)
		}

		affected, _ := result.RowsAffected()
		totalUpdated += affected
	}

	return totalUpdated, nil
}

// BatchCountByAssetIDs returns the count of findings for multiple assets in one query.
// Security: Requires tenantID to prevent cross-tenant data access.
// Returns a map of assetID -> count.
func (r *FindingRepository) BatchCountByAssetIDs(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (map[shared.ID]int64, error) {
	if len(assetIDs) == 0 {
		return map[shared.ID]int64{}, nil
	}

	// Convert to string array for query
	idStrings := make([]string, len(assetIDs))
	for i, id := range assetIDs {
		idStrings[i] = id.String()
	}

	// Security: Include tenant_id in WHERE clause
	query := `
		SELECT asset_id, COUNT(*) as count
		FROM findings
		WHERE tenant_id = $1 AND asset_id = ANY($2)
		GROUP BY asset_id
	`

	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), pq.Array(idStrings))
	if err != nil {
		return nil, fmt.Errorf("failed to count findings by assets: %w", err)
	}
	defer rows.Close()

	result := make(map[shared.ID]int64, len(assetIDs))
	// Initialize all assets with 0 count
	for _, id := range assetIDs {
		result[id] = 0
	}

	for rows.Next() {
		var assetIDStr string
		var count int64
		if err := rows.Scan(&assetIDStr, &count); err != nil {
			return nil, fmt.Errorf("failed to scan count: %w", err)
		}
		assetID, err := shared.IDFromString(assetIDStr)
		if err != nil {
			continue
		}
		result[assetID] = count
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating counts: %w", err)
	}

	return result, nil
}

// Helper methods

func (r *FindingRepository) selectQuery() string {
	return `
		SELECT id, tenant_id, vulnerability_id, asset_id, branch_id, component_id, source,
			tool_name, tool_id, tool_version, rule_id, rule_name, file_path, start_line, end_line,
			start_column, end_column, snippet, context_snippet, context_start_line,
			title, description, message,
			severity, cvss_score, cvss_vector, cve_id, cwe_ids, owasp_ids, tags,
			status, resolution, closure_reason, verification, observation_state, validation_outcome, sub_status_id, resolved_at, resolved_by,
			assigned_to, assigned_at, assigned_by,
			verified_at, verified_by,
			sla_deadline, sla_status,
			first_detected_at, last_seen_at, first_detected_branch, first_detected_commit, last_seen_branch, last_seen_commit,
			related_issue_url, related_pr_url,
			duplicate_of, duplicate_count, comments_count,
			acceptance_expires_at,
			scan_id, fingerprint, sensor_id, metadata, pentest_campaign_id, created_at, updated_at,
			confidence, impact, likelihood, vulnerability_class, subcategory,
			baseline_state, kind, rank, occurrence_count, correlation_id,
			partial_fingerprints, related_locations, stacks, attachments, work_item_uris, hosted_viewer_uri,
			exposure_vector, is_network_accessible, is_internet_accessible, attack_prerequisites,
			epss_score, epss_percentile, is_in_kev, kev_due_date,
			priority_class, priority_class_reason, priority_class_override, priority_class_overridden_by, priority_class_overridden_at,
			is_reachable, reachable_from_count,
			remediation_type, estimated_fix_time, fix_complexity, remedy_available,
			data_exposure_risk, reputational_impact, compliance_impact,
			remediation, created_by, ingest_channel,
			` + findingTypeColumnsSQL + `,
			` + findingNetworkColumnsSQL + `,
			` + findingScannerColumnsSQL + `,
			` + findingSeverityColumnsSQL + `,
			branch_only, asset_out_of_scope, row_version, sla_kev_capped, ` + findingPracticeColumnsSQL + `,
			` + findingVerificationColumnsSQL + `,
			decision_seen_count, decision_last_seen_at, ` + detailOriginsColumn + `,
			` + findingExploitFeedColumnsSQL + `,
			EXISTS(SELECT 1 FROM finding_data_flows df WHERE df.finding_id = findings.id) AS has_data_flow
		FROM findings
	`
}

func (r *FindingRepository) scanFinding(row *sql.Row, notFoundErr error) (*vulnerability.Finding, error) {
	finding, err := r.doScan(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, notFoundErr
		}
		return nil, fmt.Errorf("failed to scan finding: %w", err)
	}
	return finding, nil
}

func (r *FindingRepository) scanFindingFromRows(rows *sql.Rows) (*vulnerability.Finding, error) {
	return r.doScan(rows.Scan)
}

func (r *FindingRepository) doScan(scan func(dest ...any) error) (*vulnerability.Finding, error) {
	var (
		idStr               string
		tenantIDStr         string
		vulnerabilityID     sql.NullString
		assetIDStr          sql.NullString
		branchID            sql.NullString
		componentID         sql.NullString
		source              string
		toolName            string
		toolID              sql.NullString
		toolVersion         sql.NullString
		ruleID              sql.NullString
		ruleName            sql.NullString
		filePath            sql.NullString
		startLine           sql.NullInt64
		endLine             sql.NullInt64
		startColumn         sql.NullInt64
		endColumn           sql.NullInt64
		snippet             sql.NullString
		contextSnippet      sql.NullString
		contextStartLine    sql.NullInt64
		title               sql.NullString
		description         sql.NullString
		message             string
		severity            string
		cvssScore           sql.NullFloat64
		cvssVector          sql.NullString
		cveID               sql.NullString
		cweIDs              []string
		owaspIDs            []string
		tags                []string
		status              string
		resolution          sql.NullString
		closureReason       sql.NullString
		verification        sql.NullString
		observationState    sql.NullString
		validationOutcome   sql.NullString
		subStatusID         sql.NullString
		resolvedAt          sql.NullTime
		resolvedBy          sql.NullString
		assignedTo          sql.NullString
		assignedAt          sql.NullTime
		assignedBy          sql.NullString
		verifiedAt          sql.NullTime
		verifiedBy          sql.NullString
		slaDeadline         sql.NullTime
		slaStatus           sql.NullString
		firstDetectedAt     time.Time
		lastSeenAt          time.Time
		firstBranch         sql.NullString
		firstCommit         sql.NullString
		lastBranch          sql.NullString
		lastCommit          sql.NullString
		relatedIssue        sql.NullString
		relatedPR           sql.NullString
		duplicateOf         sql.NullString
		duplicateCount      int
		commentsCount       int
		acceptanceExpiresAt sql.NullTime
		scanID              sql.NullString
		fingerprint         string
		sensorID            sql.NullString
		metadata            []byte
		pentestCampaignID   sql.NullString
		createdAt           time.Time
		updatedAt           time.Time
		// SARIF 2.1.0 fields
		confidence          sql.NullInt64
		impact              sql.NullString
		likelihood          sql.NullString
		vulnerabilityClass  []string
		subcategory         []string
		baselineState       sql.NullString
		kind                sql.NullString
		rank                sql.NullFloat64
		occurrenceCount     sql.NullInt64
		correlationID       sql.NullString
		partialFingerprints []byte
		relatedLocations    []byte
		stacks              []byte
		attachments         []byte
		workItemURIs        []string
		hostedViewerURI     sql.NullString
		// CTEM fields
		exposureVector       sql.NullString
		isNetworkAccessible  sql.NullBool
		isInternetAccessible sql.NullBool
		attackPrerequisites  sql.NullString
		// Priority classification (RFC-004)
		epssScore                 sql.NullFloat64
		epssPercentile            sql.NullFloat64
		isInKEV                   sql.NullBool
		kevDueDate                sql.NullTime
		priorityClass             sql.NullString
		priorityClassReason       sql.NullString
		priorityClassOverride     sql.NullBool
		priorityClassOverriddenBy sql.NullString
		priorityClassOverriddenAt sql.NullTime
		isReachable               sql.NullBool
		reachableFromCount        sql.NullInt64
		remediationType           sql.NullString
		estimatedFixTime          sql.NullInt64
		fixComplexity             sql.NullString
		remedyAvailable           sql.NullBool
		dataExposureRisk          sql.NullString
		reputationalImpact        sql.NullBool
		complianceImpact          []string
		// Remediation JSONB
		remediation []byte
		// Creator (pentest ownership)
		createdBy sql.NullString
		// Provenance channel — nullable; NULL means unrecorded.
		ingestChannel sql.NullString
		// Branch-only mark (migration 001138)
		branchOnly      bool
		assetOutOfScope bool
		// The deadline came from the known exploited cap.
		slaKEVCapped bool
		// Data flow flag
		hasDataFlow bool
	)

	var typeCols findingTypeScan
	var netCols findingNetworkScan
	var scanCols findingScannerScan
	var sevCols findingSeverityScan
	dests := []any{
		&idStr, &tenantIDStr, &vulnerabilityID, &assetIDStr, &branchID, &componentID, &source,
		&toolName, &toolID, &toolVersion, &ruleID, &ruleName, &filePath, &startLine, &endLine,
		&startColumn, &endColumn, &snippet, &contextSnippet, &contextStartLine,
		&title, &description, &message,
		&severity, &cvssScore, &cvssVector, &cveID, pq.Array(&cweIDs), pq.Array(&owaspIDs), pq.Array(&tags),
		&status, &resolution, &closureReason, &verification, &observationState, &validationOutcome, &subStatusID, &resolvedAt, &resolvedBy,
		&assignedTo, &assignedAt, &assignedBy,
		&verifiedAt, &verifiedBy,
		&slaDeadline, &slaStatus,
		&firstDetectedAt, &lastSeenAt, &firstBranch, &firstCommit, &lastBranch, &lastCommit,
		&relatedIssue, &relatedPR,
		&duplicateOf, &duplicateCount, &commentsCount,
		&acceptanceExpiresAt,
		&scanID, &fingerprint, &sensorID, &metadata, &pentestCampaignID, &createdAt, &updatedAt,
		&confidence, &impact, &likelihood, pq.Array(&vulnerabilityClass), pq.Array(&subcategory),
		&baselineState, &kind, &rank, &occurrenceCount, &correlationID,
		&partialFingerprints, &relatedLocations, &stacks, &attachments, pq.Array(&workItemURIs), &hostedViewerURI,
		&exposureVector, &isNetworkAccessible, &isInternetAccessible, &attackPrerequisites,
		&epssScore, &epssPercentile, &isInKEV, &kevDueDate,
		&priorityClass, &priorityClassReason, &priorityClassOverride, &priorityClassOverriddenBy, &priorityClassOverriddenAt,
		&isReachable, &reachableFromCount,
		&remediationType, &estimatedFixTime, &fixComplexity, &remedyAvailable,
		&dataExposureRisk, &reputationalImpact, pq.Array(&complianceImpact),
		&remediation, &createdBy, &ingestChannel,
	}
	dests = append(dests, typeCols.dests()...)
	dests = append(dests, netCols.dests()...)
	dests = append(dests, scanCols.dests()...)
	var rowVersion int64
	dests = append(dests, sevCols.dests()...)
	var practice string
	var practiceReason sql.NullString
	var verificationState string
	var holdReasons pq.StringArray
	var decisionSeenCount int
	var decisionLastSeenAt sql.NullTime
	var detailOrigins []byte
	var feedCols findingExploitFeedScan
	dests = append(dests, &branchOnly, &assetOutOfScope, &rowVersion, &slaKEVCapped, &practice, &practiceReason, &verificationState, &holdReasons,
		&decisionSeenCount, &decisionLastSeenAt, &detailOrigins)
	dests = append(dests, feedCols.dests()...)
	dests = append(dests, &hasDataFlow)
	if err := scanNullAsZero(scanFunc(scan), dests...); err != nil {
		return nil, err
	}

	f, err := r.reconstruct(findingRow{
		idStr, tenantIDStr, vulnerabilityID, assetIDStr, branchID, componentID, source,
		toolName, toolID, toolVersion, ruleID, ruleName, filePath,
		int(startLine.Int64), int(endLine.Int64), int(startColumn.Int64), int(endColumn.Int64),
		snippet, contextSnippet, int(contextStartLine.Int64),
		title, description, message,
		severity, cvssScore, cvssVector, cveID, cweIDs, owaspIDs, tags,
		status, resolution, closureReason, verification, observationState, validationOutcome, subStatusID, resolvedAt, resolvedBy,
		assignedTo, assignedAt, assignedBy,
		verifiedAt, verifiedBy,
		slaDeadline, slaStatus,
		firstDetectedAt, lastSeenAt, firstBranch, firstCommit, lastBranch, lastCommit,
		relatedIssue, relatedPR,
		duplicateOf, duplicateCount, commentsCount,
		acceptanceExpiresAt,
		scanID, fingerprint, sensorID, metadata, pentestCampaignID, createdAt, updatedAt,
		// SARIF fields
		confidence, impact, likelihood, vulnerabilityClass, subcategory,
		baselineState, kind, rank, occurrenceCount, correlationID,
		partialFingerprints, relatedLocations, stacks, attachments, workItemURIs, hostedViewerURI,
		// CTEM fields
		exposureVector, isNetworkAccessible, isInternetAccessible, attackPrerequisites,
		// Priority classification (RFC-004)
		epssScore, epssPercentile, isInKEV, kevDueDate,
		priorityClass, priorityClassReason, priorityClassOverride, priorityClassOverriddenBy, priorityClassOverriddenAt,
		isReachable, reachableFromCount,
		remediationType, estimatedFixTime, fixComplexity, remedyAvailable,
		dataExposureRisk, reputationalImpact, complianceImpact,
		// Remediation JSONB
		remediation,
		// Creator (pentest ownership)
		createdBy,
		ingestChannel,
		// Data flow flag
		hasDataFlow,
	})
	if err != nil {
		return nil, err
	}
	f.RestoreTypeDetails(typeCols.details())
	f.RestoreNetwork(netCols.location())
	f.RestoreScannerDetails(scanCols.details())
	f.RestoreSeverityProvenance(sevCols.provenance())
	f.RestoreBranchOnly(branchOnly)
	f.RestoreAssetOutOfScope(assetOutOfScope)
	f.RestoreSLAKEVCapped(slaKEVCapped)
	f.RestorePractice(vulnerability.Practice(practice), practiceReason.String)
	f.RestoreVerification(vulnerability.VerificationState(verificationState), holdReasons)
	f.RestoreRowVersion(rowVersion)
	f.RestoreDecisionSightings(decisionSeenCount, optTime(decisionLastSeenAt))
	f.RestoreExploitFeed(feedCols.feed())
	if err := restoreDetailOrigins(f, detailOrigins); err != nil {
		return nil, err
	}
	return f, nil
}

// findingRow contains scanned row data for a finding.
type findingRow struct {
	idStr               string
	tenantIDStr         string
	vulnerabilityID     sql.NullString
	assetIDStr          sql.NullString // nullable since migration 000112
	branchID            sql.NullString
	componentID         sql.NullString
	source              string
	toolName            string
	toolID              sql.NullString
	toolVersion         sql.NullString
	ruleID              sql.NullString
	ruleName            sql.NullString
	filePath            sql.NullString
	startLine           int
	endLine             int
	startColumn         int
	endColumn           int
	snippet             sql.NullString
	contextSnippet      sql.NullString
	contextStartLine    int
	title               sql.NullString
	description         sql.NullString
	message             string
	severity            string
	cvssScore           sql.NullFloat64
	cvssVector          sql.NullString
	cveID               sql.NullString
	cweIDs              []string
	owaspIDs            []string
	tags                []string
	status              string
	resolution          sql.NullString
	closureReason       sql.NullString
	verification        sql.NullString
	observationState    sql.NullString
	validationOutcome   sql.NullString
	subStatusID         sql.NullString
	resolvedAt          sql.NullTime
	resolvedBy          sql.NullString
	assignedTo          sql.NullString
	assignedAt          sql.NullTime
	assignedBy          sql.NullString
	verifiedAt          sql.NullTime
	verifiedBy          sql.NullString
	slaDeadline         sql.NullTime
	slaStatus           sql.NullString
	firstDetectedAt     time.Time
	lastSeenAt          time.Time
	firstBranch         sql.NullString
	firstCommit         sql.NullString
	lastBranch          sql.NullString
	lastCommit          sql.NullString
	relatedIssue        sql.NullString
	relatedPR           sql.NullString
	duplicateOf         sql.NullString
	duplicateCount      int
	commentsCount       int
	acceptanceExpiresAt sql.NullTime
	scanID              sql.NullString
	fingerprint         string
	sensorID            sql.NullString
	metadata            []byte
	pentestCampaignID   sql.NullString
	createdAt           time.Time
	updatedAt           time.Time
	// SARIF 2.1.0 fields
	confidence          sql.NullInt64
	impact              sql.NullString
	likelihood          sql.NullString
	vulnerabilityClass  []string
	subcategory         []string
	baselineState       sql.NullString
	kind                sql.NullString
	rank                sql.NullFloat64
	occurrenceCount     sql.NullInt64
	correlationID       sql.NullString
	partialFingerprints []byte
	relatedLocations    []byte
	stacks              []byte
	attachments         []byte
	workItemURIs        []string
	hostedViewerURI     sql.NullString
	// CTEM fields
	exposureVector       sql.NullString
	isNetworkAccessible  sql.NullBool
	isInternetAccessible sql.NullBool
	attackPrerequisites  sql.NullString
	// Priority classification (RFC-004)
	epssScore                 sql.NullFloat64
	epssPercentile            sql.NullFloat64
	isInKEV                   sql.NullBool
	kevDueDate                sql.NullTime
	priorityClass             sql.NullString
	priorityClassReason       sql.NullString
	priorityClassOverride     sql.NullBool
	priorityClassOverriddenBy sql.NullString
	priorityClassOverriddenAt sql.NullTime
	isReachable               sql.NullBool
	reachableFromCount        sql.NullInt64
	remediationType           sql.NullString
	estimatedFixTime          sql.NullInt64
	fixComplexity             sql.NullString
	remedyAvailable           sql.NullBool
	dataExposureRisk          sql.NullString
	reputationalImpact        sql.NullBool
	complianceImpact          []string
	// Remediation JSONB
	remediation []byte
	// Creator (pentest ownership)
	createdBy sql.NullString
	// Provenance channel — nullable; NULL means unrecorded.
	ingestChannel sql.NullString
	// Data flow flag
	hasDataFlow bool
}

func (r *FindingRepository) reconstruct(row findingRow) (*vulnerability.Finding, error) {
	parsedID, err := shared.IDFromString(row.idStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse id: %w", err)
	}

	parsedTenantID, err := shared.IDFromString(row.tenantIDStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse tenant_id: %w", err)
	}

	// asset_id is nullable for pentest findings (migration 000112).
	// Zero ID indicates "no linked asset".
	var parsedAssetID shared.ID
	if row.assetIDStr.Valid && row.assetIDStr.String != "" {
		id, err := shared.IDFromString(row.assetIDStr.String)
		if err != nil {
			return nil, fmt.Errorf("failed to parse asset id: %w", err)
		}
		parsedAssetID = id
	}

	var vulnID *shared.ID
	if row.vulnerabilityID.Valid {
		id, err := shared.IDFromString(row.vulnerabilityID.String)
		if err == nil {
			vulnID = &id
		}
	}

	var parsedBranchID *shared.ID
	if row.branchID.Valid {
		id, err := shared.IDFromString(row.branchID.String)
		if err == nil {
			parsedBranchID = &id
		}
	}

	var compID *shared.ID
	if row.componentID.Valid {
		id, err := shared.IDFromString(row.componentID.String)
		if err == nil {
			compID = &id
		}
	}

	source, _ := vulnerability.ParseFindingSource(row.source)
	severity, _ := vulnerability.ParseSeverity(row.severity)
	status, _ := vulnerability.ParseFindingStatus(row.status)

	var meta map[string]any
	if len(row.metadata) > 0 {
		if err := json.Unmarshal(row.metadata, &meta); err != nil {
			meta = make(map[string]any)
		}
	}

	var cvssScore *float64
	if row.cvssScore.Valid {
		cvssScore = &row.cvssScore.Float64
	}

	// Parse SARIF JSONB fields
	var partialFingerprints map[string]string
	if len(row.partialFingerprints) > 0 {
		if err := json.Unmarshal(row.partialFingerprints, &partialFingerprints); err != nil {
			partialFingerprints = make(map[string]string)
		}
	}

	var relatedLocations []vulnerability.FindingLocation
	if len(row.relatedLocations) > 0 {
		if err := json.Unmarshal(row.relatedLocations, &relatedLocations); err != nil {
			relatedLocations = []vulnerability.FindingLocation{}
		}
	}

	var stacks []vulnerability.StackTrace
	if len(row.stacks) > 0 {
		if err := json.Unmarshal(row.stacks, &stacks); err != nil {
			stacks = []vulnerability.StackTrace{}
		}
	}

	var attachments []vulnerability.Attachment
	if len(row.attachments) > 0 {
		if err := json.Unmarshal(row.attachments, &attachments); err != nil {
			attachments = []vulnerability.Attachment{}
		}
	}

	var confidence *int
	if row.confidence.Valid {
		c := int(row.confidence.Int64)
		confidence = &c
	}

	var rank *float64
	if row.rank.Valid {
		rank = &row.rank.Float64
	}

	// Parse CTEM fields
	var estimatedFixTime *int
	if row.estimatedFixTime.Valid {
		t := int(row.estimatedFixTime.Int64)
		estimatedFixTime = &t
	}

	exposureVector, _ := vulnerability.ParseExposureVector(nullStringValue(row.exposureVector))
	remediationType, _ := vulnerability.ParseRemediationType(nullStringValue(row.remediationType))
	fixComplexity, _ := vulnerability.ParseFixComplexity(nullStringValue(row.fixComplexity))
	dataExposureRisk, _ := vulnerability.ParseDataExposureRisk(nullStringValue(row.dataExposureRisk))

	// Parse priority classification fields (RFC-004)
	var epssScore *float64
	if row.epssScore.Valid {
		epssScore = &row.epssScore.Float64
	}

	var epssPercentile *float64
	if row.epssPercentile.Valid {
		epssPercentile = &row.epssPercentile.Float64
	}

	var priorityClass *vulnerability.PriorityClass
	if row.priorityClass.Valid && row.priorityClass.String != "" {
		pc, pcErr := vulnerability.ParsePriorityClass(row.priorityClass.String)
		if pcErr == nil {
			priorityClass = &pc
		}
	}

	var reachableFromCount int
	if row.reachableFromCount.Valid {
		reachableFromCount = int(row.reachableFromCount.Int64)
	}

	// SLA fields are read from the DB (selectQuery / selectQueryForEnrichment
	// both SELECT them). Previously reconstruct hard-coded nil / not_applicable,
	// which discarded the persisted deadline on every read.
	slaStatus := vulnerability.SLAStatusNotApplicable
	if row.slaStatus.Valid {
		if parsed, parseErr := vulnerability.ParseSLAStatus(row.slaStatus.String); parseErr == nil {
			slaStatus = parsed
		}
	}

	// Parse remediation JSONB
	var remediation *vulnerability.FindingRemediation
	if len(row.remediation) > 0 {
		remediation = &vulnerability.FindingRemediation{}
		if err := json.Unmarshal(row.remediation, remediation); err != nil {
			remediation = nil // Ignore unmarshal errors, use nil
		}
	}

	data := vulnerability.FindingData{
		ID:                  parsedID,
		TenantID:            parsedTenantID,
		VulnerabilityID:     vulnID,
		AssetID:             parsedAssetID,
		BranchID:            parsedBranchID,
		ComponentID:         compID,
		Source:              source,
		ToolName:            row.toolName,
		ToolID:              parseNullID(row.toolID),
		ToolVersion:         nullStringValue(row.toolVersion),
		RuleID:              nullStringValue(row.ruleID),
		RuleName:            nullStringValue(row.ruleName),
		FilePath:            nullStringValue(row.filePath),
		StartLine:           row.startLine,
		EndLine:             row.endLine,
		StartColumn:         row.startColumn,
		EndColumn:           row.endColumn,
		Snippet:             nullStringValue(row.snippet),
		ContextSnippet:      nullStringValue(row.contextSnippet),
		ContextStartLine:    row.contextStartLine,
		Title:               nullStringValue(row.title),
		Description:         nullStringValue(row.description),
		Message:             row.message,
		Recommendation:      getRecommendationFromRemediation(remediation),
		Remediation:         remediation,
		Severity:            severity,
		CVSSScore:           cvssScore,
		CVSSVector:          nullStringValue(row.cvssVector),
		CVEID:               nullStringValue(row.cveID),
		CWEIDs:              row.cweIDs,
		OWASPIDs:            row.owaspIDs,
		Tags:                row.tags,
		Status:              status,
		Resolution:          nullStringValue(row.resolution),
		ClosureReason:       nullStringValue(row.closureReason),
		Verification:        nullStringValue(row.verification),
		ObservationState:    nullStringValue(row.observationState),
		ValidationOutcome:   nullStringValue(row.validationOutcome),
		SubStatusID:         parseNullID(row.subStatusID),
		ResolvedAt:          nullTimeValue(row.resolvedAt),
		ResolvedBy:          parseNullID(row.resolvedBy),
		AssignedTo:          parseNullID(row.assignedTo),
		AssignedAt:          nullTimeValue(row.assignedAt),
		AssignedBy:          parseNullID(row.assignedBy),
		VerifiedAt:          nullTimeValue(row.verifiedAt),
		VerifiedBy:          parseNullID(row.verifiedBy),
		SLADeadline:         nullTimeValue(row.slaDeadline),
		SLAStatus:           slaStatus,
		FirstDetectedAt:     row.firstDetectedAt,
		LastSeenAt:          row.lastSeenAt,
		FirstDetectedBranch: nullStringValue(row.firstBranch),
		FirstDetectedCommit: nullStringValue(row.firstCommit),
		LastSeenBranch:      nullStringValue(row.lastBranch),
		LastSeenCommit:      nullStringValue(row.lastCommit),
		RelatedIssueURL:     nullStringValue(row.relatedIssue),
		RelatedPRURL:        nullStringValue(row.relatedPR),
		DuplicateOf:         parseNullID(row.duplicateOf),
		DuplicateCount:      row.duplicateCount,
		CommentsCount:       row.commentsCount,
		AcceptanceExpiresAt: nullTimeValue(row.acceptanceExpiresAt),
		ScanID:              nullStringValue(row.scanID),
		Fingerprint:         row.fingerprint,
		SensorID:            parseNullID(row.sensorID),
		IngestChannel:       vulnerability.IngestChannel(nullStringValue(row.ingestChannel)),
		Metadata:            meta,
		// For pentest findings, source_metadata keys live inside the same
		// metadata JSONB column. Copy the full map so the handler's
		// toUnifiedPentestFindingResponse() can read steps_to_reproduce,
		// poc_code, business_impact, etc. from SourceMetadata().
		SourceMetadata:    meta,
		PentestCampaignID: parseNullID(row.pentestCampaignID),
		CreatedAt:         row.createdAt,
		UpdatedAt:         row.updatedAt,
		CreatedBy:         parseNullID(row.createdBy),
		// SARIF 2.1.0 fields
		Confidence:          confidence,
		Impact:              nullStringValue(row.impact),
		Likelihood:          nullStringValue(row.likelihood),
		VulnerabilityClass:  row.vulnerabilityClass,
		Subcategory:         row.subcategory,
		BaselineState:       nullStringValue(row.baselineState),
		Kind:                nullStringValue(row.kind),
		Rank:                rank,
		OccurrenceCount:     int(row.occurrenceCount.Int64),
		CorrelationID:       nullStringValue(row.correlationID),
		PartialFingerprints: partialFingerprints,
		RelatedLocations:    relatedLocations,
		Stacks:              stacks,
		Attachments:         attachments,
		WorkItemURIs:        row.workItemURIs,
		HostedViewerURI:     nullStringValue(row.hostedViewerURI),
		// CTEM fields
		ExposureVector:       exposureVector,
		IsNetworkAccessible:  nullBoolValue(row.isNetworkAccessible) != nil && *nullBoolValue(row.isNetworkAccessible),
		IsInternetAccessible: nullBoolValue(row.isInternetAccessible) != nil && *nullBoolValue(row.isInternetAccessible),
		AttackPrerequisites:  nullStringValue(row.attackPrerequisites),
		// Priority classification (RFC-004)
		EPSSScore:                 epssScore,
		EPSSPercentile:            epssPercentile,
		IsInKEV:                   row.isInKEV.Valid && row.isInKEV.Bool,
		KEVDueDate:                nullTimeValue(row.kevDueDate),
		PriorityClass:             priorityClass,
		PriorityClassReason:       nullStringValue(row.priorityClassReason),
		PriorityClassOverride:     row.priorityClassOverride.Valid && row.priorityClassOverride.Bool,
		PriorityClassOverriddenBy: parseNullID(row.priorityClassOverriddenBy),
		PriorityClassOverriddenAt: nullTimeValue(row.priorityClassOverriddenAt),
		IsReachable:               row.isReachable.Valid && row.isReachable.Bool,
		ReachableFromCount:        reachableFromCount,
		RemediationType:           remediationType,
		EstimatedFixTime:          estimatedFixTime,
		FixComplexity:             fixComplexity,
		RemedyAvailable:           nullBoolValue(row.remedyAvailable) != nil && *nullBoolValue(row.remedyAvailable),
		DataExposureRisk:          dataExposureRisk,
		ReputationalImpact:        nullBoolValue(row.reputationalImpact) != nil && *nullBoolValue(row.reputationalImpact),
		ComplianceImpact:          row.complianceImpact,
		// Data flow flag (from subquery)
		HasDataFlow: row.hasDataFlow,
	}

	return vulnerability.ReconstituteFinding(data), nil
}

// ListByAssetID retrieves findings for an asset.
// Security: Requires tenantID to prevent cross-tenant data access.
func (r *FindingRepository) ListByAssetID(ctx context.Context, tenantID, assetID shared.ID, opts vulnerability.FindingListOptions, page pagination.Pagination) (pagination.Result[*vulnerability.Finding], error) {
	filter := vulnerability.NewFindingFilter().WithTenantID(tenantID).WithAssetID(assetID)
	return r.List(ctx, filter, opts, page)
}

// CountByAssetID returns the count of findings for an asset.
// Security: Requires tenantID to prevent cross-tenant data access.
// CountWindow returns, for the trailing `days` window, how many findings were
// newly detected (created_at) and how many were resolved (resolved_at, status
// resolved/verified) — the new-vs-resolved trend a digest reports. Tenant-scoped.
func (r *FindingRepository) CountWindow(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, days int) (newCount, resolvedCount int64, err error) {
	if days <= 0 {
		days = 7
	}
	// A non-nil scope counts only findings on in-scope assets ($3, $4).
	args := []any{tenantID.String(), days}
	inScope, args := dataScopeCond("asset_id", scope, args)
	query := `
		SELECT
			COALESCE(SUM(CASE WHEN created_at >= NOW() - ($2::int || ' days')::interval THEN 1 ELSE 0 END), 0) AS new_count,
			COALESCE(SUM(CASE WHEN resolved_at >= NOW() - ($2::int || ' days')::interval
				AND status = 'resolved' THEN 1 ELSE 0 END), 0) AS resolved_count
		FROM findings
		WHERE tenant_id = $1 AND ` + inScope
	if err = r.db.QueryRowContext(ctx, query, args...).Scan(&newCount, &resolvedCount); err != nil {
		return 0, 0, fmt.Errorf("failed to count finding window: %w", err)
	}
	return newCount, resolvedCount, nil
}

func (r *FindingRepository) CountByAssetID(ctx context.Context, tenantID, assetID shared.ID) (int64, error) {
	// Security: Include tenant_id in WHERE clause
	query := `SELECT COUNT(*) FROM findings WHERE asset_id = $1 AND tenant_id = $2`

	var count int64
	err := r.db.QueryRowContext(ctx, query, assetID.String(), tenantID.String()).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count findings: %w", err)
	}

	return count, nil
}

// KEVCriticalCountsByAsset returns, per asset, the number of OPEN findings that
// are in CISA-KEV and that are critical severity, in total and without pentest
// findings. Findings seen on a feature branch only, held for a check or on an
// out-of-scope asset do not count. Used by exposure-chain analysis to identify which assets are worth
// reaching in an attack path. Tenant-scoped, and the same for every caller: the
// result is cached for the organization and must be narrowed before a person
// sees it (PentestCountsByAsset).
func (r *FindingRepository) KEVCriticalCountsByAsset(ctx context.Context, tenantID shared.ID) (map[string]vulnerability.AssetRiskCounts, error) {
	query := `
		SELECT asset_id,
			COUNT(*) FILTER (WHERE is_in_kev) AS kev_count,
			COUNT(*) FILTER (WHERE severity = 'critical') AS critical_count,
			COUNT(*) FILTER (WHERE is_in_kev AND source <> 'pentest') AS shared_kev_count,
			COUNT(*) FILTER (WHERE severity = 'critical' AND source <> 'pentest') AS shared_critical_count
		FROM findings
		WHERE tenant_id = $1
			AND asset_id IS NOT NULL
			-- The open set (OpenStatuses): includes fix_applied, which is
			-- "fix marked, NOT yet verified" — such a KEV/critical finding is
			-- still a live exposure and must stay on the attack path.
			AND ` + vulnerability.OpenStatusSQL("status") + ` AND ` + vulnerability.NotHeldSQL("verification_state") + `
			AND NOT branch_only AND NOT asset_out_of_scope
			-- A version-based match below the likely threshold is a
			-- potential vulnerability, not an attack-path hop.
			AND NOT (tool_name = 'version-match' AND COALESCE(last_seen_tool, tool_name) = 'version-match'
				AND COALESCE(confidence, 0) < 80
				AND metadata->'version_match'->'confirmed_by' IS NULL)
		GROUP BY asset_id
		HAVING COUNT(*) FILTER (WHERE is_in_kev) > 0
			OR COUNT(*) FILTER (WHERE severity = 'critical') > 0`

	rows, err := r.db.QueryContext(ctx, query, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to count kev/critical findings by asset: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string]vulnerability.AssetRiskCounts)
	for rows.Next() {
		var assetID string
		var n vulnerability.AssetRiskCounts
		if err := rows.Scan(&assetID, &n.KEV, &n.Critical, &n.SharedKEV, &n.SharedCritical); err != nil {
			return nil, fmt.Errorf("failed to scan kev/critical counts: %w", err)
		}
		out[assetID] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed iterating kev/critical counts: %w", err)
	}
	return out, nil
}

// PentestCountsByAsset returns, per asset, the OPEN pentest findings the
// finding viewer on ctx may see (findingViewerCond): the part of the counts
// above and of the attack-path finding counts that differs between people.
func (r *FindingRepository) PentestCountsByAsset(ctx context.Context, tenantID shared.ID) (map[string]vulnerability.PentestAssetCounts, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.asset_id,
			COUNT(*),
			COUNT(*) FILTER (WHERE f.is_in_kev),
			COUNT(*) FILTER (WHERE f.severity = 'critical')
		FROM findings f
		WHERE f.tenant_id = $1 AND f.source = 'pentest' AND f.asset_id IS NOT NULL
			AND `+vulnerability.OpenStatusSQL("f.status")+` AND `+vulnerability.NotHeldSQL("f.verification_state")+`
			AND NOT f.branch_only AND NOT f.asset_out_of_scope
			AND `+findingViewerCond(ctx, "f", "$1", nil)+`
		GROUP BY f.asset_id`, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to count pentest findings by asset: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string]vulnerability.PentestAssetCounts)
	for rows.Next() {
		var assetID string
		var n vulnerability.PentestAssetCounts
		if err := rows.Scan(&assetID, &n.Open, &n.KEV, &n.Critical); err != nil {
			return nil, fmt.Errorf("failed to scan pentest counts: %w", err)
		}
		out[assetID] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed iterating pentest counts: %w", err)
	}
	return out, nil
}

// CountOpenByAssetID returns the count of open findings for an asset.
// Security: Requires tenantID to prevent cross-tenant data access.
func (r *FindingRepository) CountOpenByAssetID(ctx context.Context, tenantID, assetID shared.ID) (int64, error) {
	// Security: Include tenant_id in WHERE clause.
	// 'open' is NOT a valid finding status (the enum is new/confirmed/
	// in_progress/fix_applied/resolved/...), so the old IN ('open','in_progress')
	// silently counted ONLY in_progress and dropped new+confirmed. Use the same
	// open-status set the rest of this repository uses for open counts.
	query := `SELECT COUNT(*) FROM findings WHERE asset_id = $1 AND tenant_id = $2 AND ` + vulnerability.OpenStatusSQL("status")

	var count int64
	err := r.db.QueryRowContext(ctx, query, assetID.String(), tenantID.String()).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count open findings: %w", err)
	}

	return count, nil
}

// DeleteByAssetID removes all findings for an asset.
// Security: Requires tenantID to prevent cross-tenant deletion.
func (r *FindingRepository) DeleteByAssetID(ctx context.Context, tenantID, assetID shared.ID) error {
	// Security: Include tenant_id in WHERE clause
	query := `DELETE FROM findings WHERE asset_id = $1 AND tenant_id = $2`

	_, err := r.db.ExecContext(ctx, query, assetID.String(), tenantID.String())
	if err != nil {
		return fmt.Errorf("failed to delete findings: %w", err)
	}

	return nil
}

// GetStats returns aggregated statistics for findings of a tenant.
// dataScopeUserID: if non-nil, only count findings for assets accessible to this user.
// filter: optional asset / source narrowing, applied to every number returned.
func (r *FindingRepository) GetStats(ctx context.Context, tenantID shared.ID, dataScopeUserID *shared.ID, filter vulnerability.FindingStatsFilter) (*vulnerability.FindingStats, error) {
	// Query for total and counts by severity, status, source in one go
	// Statuses: new, confirmed, in_progress, resolved, false_positive, accepted, duplicate
	query := findingStatsSelect + `
		WHERE tenant_id = $1
	`

	args := []any{tenantID.String()}

	// Layer 2: Data Scope - count only the user's in-scope findings. Fail
	// closed: a user with no scope row counts nothing.
	if dataScopeUserID != nil {
		query += ` AND asset_id IN (SELECT asset_id FROM user_accessible_assets WHERE user_id = $2 AND tenant_id = $1) AND ` +
			filterspec.NotHiddenSQL("asset_id", 2, 1)
		args = append(args, dataScopeUserID.String())
	}

	// Asset filter — used when the page is `/findings?assetId=…` so
	// the severity cards reflect the same filtered table the user is
	// looking at, not the global tenant counts.
	if filter.AssetID != nil {
		args = append(args, filter.AssetID.String())
		query += fmt.Sprintf(" AND asset_id = $%d", len(args))
	}
	// Private program findings hidden from an unrestricted caller who is
	// neither an owner nor a member (RFC-065 §15.3).
	if dataScopeUserID == nil && filter.HiddenFor != nil {
		args = append(args, filter.HiddenFor.String())
		query += " AND " + filterspec.NotHiddenSQL("asset_id", len(args), 1)
	}

	// Source filter — used by the Exposures type pages (vulnerabilities,
	// secrets, code, misconfigurations) so their counts come from one
	// aggregate instead of walking the whole findings list. Same `source IN`
	// shape as the list endpoint's filter; values are bound, never inlined.
	if len(filter.Sources) > 0 {
		placeholders := make([]string, len(filter.Sources))
		for i, src := range filter.Sources {
			args = append(args, src.String())
			placeholders[i] = fmt.Sprintf("$%d", len(args))
		}
		query += fmt.Sprintf(" AND source IN (%s)", strings.Join(placeholders, ", "))
	}
	if filter.PentestMemberFor != nil {
		args = append(args, filter.PentestMemberFor.String())
		query += " AND " + vulnerability.FindingMemberVisibilitySQL("findings", "$1", fmt.Sprintf("$%d::uuid", len(args)))
	}

	return r.queryFindingStats(ctx, r.db, query, args)
}

// findingStatsSelect is the one aggregate behind every findings stats read:
// totals by severity, status and source, the state lens counts and the open
// risk posture. Callers append the WHERE clause. A var because the lens
// predicates come from vulnerability.FindingLensSQL, the same ones the
// "state" filter compiles to.
// openLens is the Open state lens predicate over findings.status.
var openLens = vulnerability.FindingLensSQL(vulnerability.FindingLensOpen)

var findingStatsSelect = `
		SELECT
			COUNT(*) as total,
			COALESCE(SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END), 0) as critical,
			COALESCE(SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END), 0) as high,
			COALESCE(SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END), 0) as medium,
			COALESCE(SUM(CASE WHEN severity = 'low' THEN 1 ELSE 0 END), 0) as low,
			COALESCE(SUM(CASE WHEN severity IN ` + vulnerability.InformationalSeveritiesSQL + ` THEN 1 ELSE 0 END), 0) as info,
			COALESCE(SUM(CASE WHEN status = 'new' THEN 1 ELSE 0 END), 0) as status_new,
			COALESCE(SUM(CASE WHEN status = 'confirmed' THEN 1 ELSE 0 END), 0) as status_confirmed,
			COALESCE(SUM(CASE WHEN status = 'in_progress' THEN 1 ELSE 0 END), 0) as status_in_progress,
			COALESCE(SUM(CASE WHEN status = 'resolved' THEN 1 ELSE 0 END), 0) as status_resolved,
			COALESCE(SUM(CASE WHEN status = 'false_positive' THEN 1 ELSE 0 END), 0) as status_false_positive,
			COALESCE(SUM(CASE WHEN status = 'accepted' THEN 1 ELSE 0 END), 0) as status_accepted,
			COALESCE(SUM(CASE WHEN status = 'duplicate' THEN 1 ELSE 0 END), 0) as status_duplicate,
			COALESCE(SUM(CASE WHEN status = 'draft' THEN 1 ELSE 0 END), 0) as status_draft,
			COALESCE(SUM(CASE WHEN status = 'in_review' THEN 1 ELSE 0 END), 0) as status_in_review,
			COALESCE(SUM(CASE WHEN status = 'fix_applied' THEN 1 ELSE 0 END), 0) as status_fix_applied,
			COALESCE(SUM(CASE WHEN source = 'sast' THEN 1 ELSE 0 END), 0) as source_sast,
			COALESCE(SUM(CASE WHEN source = 'dast' THEN 1 ELSE 0 END), 0) as source_dast,
			COALESCE(SUM(CASE WHEN source = 'sca' THEN 1 ELSE 0 END), 0) as source_sca,
			COALESCE(SUM(CASE WHEN source = 'secret' THEN 1 ELSE 0 END), 0) as source_secret,
			COALESCE(SUM(CASE WHEN source = 'iac' THEN 1 ELSE 0 END), 0) as source_iac,
			COALESCE(SUM(CASE WHEN source = 'container' THEN 1 ELSE 0 END), 0) as source_container,
			COALESCE(SUM(CASE WHEN source = 'manual' THEN 1 ELSE 0 END), 0) as source_manual,
			COALESCE(SUM(CASE WHEN source = 'pentest' THEN 1 ELSE 0 END), 0) as source_pentest,
			COALESCE(SUM(CASE WHEN source = 'external' THEN 1 ELSE 0 END), 0) as source_external,
			-- Risk posture over the Open lens: the same predicate as the
			-- "Open" state tab, so a card and the tab never disagree.
			COUNT(*) FILTER (WHERE ` + vulnerability.OpenKEVFindingSQL("findings") + `) as kev_open,
			COUNT(*) FILTER (WHERE epss_score >= 0.1 AND ` + openLens + `) as epss_high_open,
			COUNT(*) FILTER (WHERE ` + vulnerability.PastDueSQL("") + ` AND ` + openLens + `) as sla_breached,
			COUNT(*) FILTER (WHERE severity = 'critical' AND ` + openLens + `) as open_critical,
			COUNT(*) FILTER (WHERE severity = 'high' AND ` + openLens + `) as open_high,
			COUNT(*) FILTER (WHERE severity = 'medium' AND ` + openLens + `) as open_medium,
			COUNT(*) FILTER (WHERE severity = 'low' AND ` + openLens + `) as open_low,
			COUNT(*) FILTER (WHERE severity IN ` + vulnerability.InformationalSeveritiesSQL + ` AND ` + openLens + `) as open_info,
			-- Fixes claimed by an owner, waiting for a verifier: the verification
			-- queue. Pentest findings are verified in their own module (the
			-- grouped queue and the verify actions leave them out), so they
			-- are not counted here either.
			COUNT(*) FILTER (WHERE status = 'fix_applied' AND source <> 'pentest') as awaiting_verification,
			COUNT(*) FILTER (WHERE ` + vulnerability.FindingLensSQL(vulnerability.FindingLensOpen) + `) as state_open,
			COUNT(*) FILTER (WHERE ` + vulnerability.FindingLensSQL(vulnerability.FindingLensFixed) + `) as state_fixed,
			COUNT(*) FILTER (WHERE ` + vulnerability.FindingLensSQL(vulnerability.FindingLensDispositioned) + `) as state_dispositioned
		FROM findings
`

// queryFindingStats runs a findingStatsSelect query and maps its row.
func (r *FindingRepository) queryFindingStats(ctx context.Context, q findingRowQuerier, query string, args []any) (*vulnerability.FindingStats, error) {
	stats := vulnerability.NewFindingStats()

	var (
		total, critical, high, medium, low, info                     int64
		statusNew, statusConfirmed, statusInProgress, statusResolved int64
		statusDraft, statusInReview, statusFixApplied                int64
		statusFalsePositive, statusAccepted, statusDuplicate         int64
		sourceSast, sourceDast, sourceSca, sourceSecret              int64
		sourceIac, sourceContainer, sourceManual, sourcePentest      int64
		sourceExternal                                               int64
		kevOpen, epssHighOpen, slaBreached                           int64
		openCritical, openHigh, openMedium, openLow, openInfo        int64
		awaitingVerification                                         int64
		stateOpen, stateFixed, stateDispositioned                    int64
	)

	err := q.QueryRowContext(ctx, query, args...).Scan(
		&total,
		&critical, &high, &medium, &low, &info,
		&statusNew, &statusConfirmed, &statusInProgress, &statusResolved,
		&statusFalsePositive, &statusAccepted, &statusDuplicate,
		&statusDraft, &statusInReview,
		&statusFixApplied,
		&sourceSast, &sourceDast, &sourceSca, &sourceSecret,
		&sourceIac, &sourceContainer, &sourceManual, &sourcePentest,
		&sourceExternal,
		&kevOpen, &epssHighOpen, &slaBreached,
		&openCritical, &openHigh, &openMedium, &openLow, &openInfo,
		&awaitingVerification,
		&stateOpen, &stateFixed, &stateDispositioned,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to get finding stats: %w", err)
	}

	stats.Total = total

	// By severity
	stats.BySeverity[vulnerability.SeverityCritical] = critical
	stats.BySeverity[vulnerability.SeverityHigh] = high
	stats.BySeverity[vulnerability.SeverityMedium] = medium
	stats.BySeverity[vulnerability.SeverityLow] = low
	stats.BySeverity[vulnerability.SeverityInfo] = info // info + none (CVSS 0.0)

	// By status: every status of the lifecycle
	stats.ByStatus[vulnerability.FindingStatusNew] = statusNew
	stats.ByStatus[vulnerability.FindingStatusConfirmed] = statusConfirmed
	stats.ByStatus[vulnerability.FindingStatusInProgress] = statusInProgress
	stats.ByStatus[vulnerability.FindingStatusResolved] = statusResolved
	stats.ByStatus[vulnerability.FindingStatusFalsePositive] = statusFalsePositive
	stats.ByStatus[vulnerability.FindingStatusAccepted] = statusAccepted
	stats.ByStatus[vulnerability.FindingStatusDuplicate] = statusDuplicate
	stats.ByStatus[vulnerability.FindingStatusDraft] = statusDraft
	stats.ByStatus[vulnerability.FindingStatusInReview] = statusInReview
	stats.ByStatus[vulnerability.FindingStatusFixApplied] = statusFixApplied

	// By source
	stats.BySource[vulnerability.FindingSourceSAST] = sourceSast
	stats.BySource[vulnerability.FindingSourceDAST] = sourceDast
	stats.BySource[vulnerability.FindingSourceSCA] = sourceSca
	stats.BySource[vulnerability.FindingSourceSecret] = sourceSecret
	stats.BySource[vulnerability.FindingSourceIaC] = sourceIac
	stats.BySource[vulnerability.FindingSourceContainer] = sourceContainer
	stats.BySource[vulnerability.FindingSourceManual] = sourceManual
	stats.BySource[vulnerability.FindingSourcePentest] = sourcePentest
	stats.BySource[vulnerability.FindingSourceExternal] = sourceExternal

	// Open is the open lens (the findings list's state=open), the one
	// definition every surface and the scheduled report use: it includes
	// fix_applied (awaiting verification) and leaves out unpublished pentest
	// findings (draft, in_review).
	stats.OpenCount = stateOpen
	stats.ResolvedCount = statusResolved

	stats.KevOpen = kevOpen
	stats.EpssHighOpen = epssHighOpen
	stats.SLABreached = slaBreached
	stats.OpenBySeverity[vulnerability.SeverityCritical] = openCritical
	stats.OpenBySeverity[vulnerability.SeverityHigh] = openHigh
	stats.OpenBySeverity[vulnerability.SeverityMedium] = openMedium
	stats.OpenBySeverity[vulnerability.SeverityLow] = openLow
	stats.OpenBySeverity[vulnerability.SeverityInfo] = openInfo
	stats.AwaitingVerification = awaitingVerification

	stats.ByState[vulnerability.FindingLensOpen] = stateOpen
	stats.ByState[vulnerability.FindingLensFixed] = stateFixed
	stats.ByState[vulnerability.FindingLensDispositioned] = stateDispositioned
	stats.ByState[vulnerability.FindingLensAll] = total

	return stats, nil
}

func (r *FindingRepository) buildWhereClause(filter vulnerability.FindingFilter) (string, []any) {
	var conditions []string
	var args []any
	argIndex := 1

	if filter.TenantID != nil {
		conditions = append(conditions, fmt.Sprintf("tenant_id = $%d", argIndex))
		args = append(args, filter.TenantID.String())
		argIndex++
	}

	if filter.AssetID != nil {
		conditions = append(conditions, fmt.Sprintf("asset_id = $%d", argIndex))
		args = append(args, filter.AssetID.String())
		argIndex++
	}

	if filter.BranchID != nil {
		// Branch-aware filter (occurrence model): a finding is "on" a branch if
		// it has an occurrence there — not just if its legacy branch_id (the
		// single first-attributed branch) happens to match. On backfilled data
		// this is equivalent to the old `branch_id = X`; going forward it
		// correctly returns the same vuln across every branch it appears on.
		// The finding's own status filter still controls open/resolved.
		//
		// BranchStatus optionally narrows by the per-branch occurrence state:
		// "open" (present now) or "fixed" (auto-resolved/closed on the branch).
		// Anything else means "any state" (default), preserving prior behaviour.
		occCond := fmt.Sprintf(
			"EXISTS (SELECT 1 FROM finding_branch_occurrences o WHERE o.finding_id = findings.id AND o.branch_id = $%d",
			argIndex)
		args = append(args, filter.BranchID.String())
		argIndex++
		switch filter.BranchStatus {
		case "open":
			occCond += " AND o.status = 'open'"
		case "fixed":
			occCond += " AND o.status IN ('auto_fixed', 'resolved')"
		}
		occCond += ")"
		conditions = append(conditions, occCond)
	}

	if filter.ComponentID != nil {
		conditions = append(conditions, fmt.Sprintf("component_id = $%d", argIndex))
		args = append(args, filter.ComponentID.String())
		argIndex++
	}

	if filter.VulnerabilityID != nil {
		conditions = append(conditions, fmt.Sprintf("vulnerability_id = $%d", argIndex))
		args = append(args, filter.VulnerabilityID.String())
		argIndex++
	}

	if len(filter.Severities) > 0 {
		// info also matches none (vulnerability.ExpandSeverityFilter).
		sevs := vulnerability.ExpandSeverityFilter(filter.Severities)
		placeholders := make([]string, len(sevs))
		for i, sev := range sevs {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, sev.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("severity IN (%s)", strings.Join(placeholders, ", ")))
	}

	if len(filter.Statuses) > 0 {
		placeholders := make([]string, len(filter.Statuses))
		for i, st := range filter.Statuses {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, st.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("status IN (%s)", strings.Join(placeholders, ", ")))
	}

	if filter.PentestPublishedToClientOnly {
		conditions = append(conditions, campaignaccess.PublishedToClientSQL("findings"))
	}

	if len(filter.ExcludeStatuses) > 0 {
		placeholders := make([]string, len(filter.ExcludeStatuses))
		for i, st := range filter.ExcludeStatuses {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, st.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("status NOT IN (%s)", strings.Join(placeholders, ", ")))
	}

	if len(filter.Sources) > 0 {
		placeholders := make([]string, len(filter.Sources))
		for i, src := range filter.Sources {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, src.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("source IN (%s)", strings.Join(placeholders, ", ")))
	}

	// SLA status filter (multi-value). Backs the SLA breach board, which asks for
	// sla_status IN ('overdue','exceeded') server-side instead of scoring one
	// capped page in the client. Uses = ANY($n) so the whole set is a single arg.
	if len(filter.SLAStatuses) > 0 {
		slaValues := make([]string, len(filter.SLAStatuses))
		for i, s := range filter.SLAStatuses {
			slaValues[i] = s.String()
		}
		conditions = append(conditions, fmt.Sprintf("%s = ANY($%d)", vulnerability.SLAStatusSQL(""), argIndex))
		args = append(args, pq.Array(slaValues))
		argIndex++
	}

	// CVE and finding-type filters. Both were on FindingFilter (the groups
	// endpoint and remediation campaigns set them) but this builder ignored
	// them, so List/Count silently returned every finding: a campaign scoped to
	// cve_ids counted, and resolved, findings outside its CVEs.
	if len(filter.CVEIDs) > 0 {
		conditions = append(conditions, fmt.Sprintf("cve_id = ANY($%d)", argIndex))
		args = append(args, pq.Array(filter.CVEIDs))
		argIndex++
	}

	if len(filter.FindingTypes) > 0 {
		types := make([]string, len(filter.FindingTypes))
		for i, t := range filter.FindingTypes {
			types[i] = string(t)
		}
		conditions = append(conditions, fmt.Sprintf("finding_type = ANY($%d)", argIndex))
		args = append(args, pq.Array(types))
		argIndex++
	}

	if len(filter.FindingIDs) > 0 {
		placeholders := make([]string, len(filter.FindingIDs))
		for i, id := range filter.FindingIDs {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, id)
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("id IN (%s)", strings.Join(placeholders, ", ")))
	}

	// CTEM prioritization filters (RFC-017).
	if len(filter.PriorityClasses) > 0 {
		placeholders := make([]string, len(filter.PriorityClasses))
		for i, pc := range filter.PriorityClasses {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, pc)
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("priority_class IN (%s)", strings.Join(placeholders, ", ")))
	}

	if filter.IsInKEV != nil {
		conditions = append(conditions, fmt.Sprintf("is_in_kev = $%d", argIndex))
		args = append(args, *filter.IsInKEV)
		argIndex++
	}

	if filter.IsReachable != nil {
		conditions = append(conditions, fmt.Sprintf("is_reachable = $%d", argIndex))
		args = append(args, *filter.IsReachable)
		argIndex++
	}

	if filter.EPSSMin != nil {
		conditions = append(conditions, fmt.Sprintf("epss_score >= $%d", argIndex))
		args = append(args, *filter.EPSSMin)
		argIndex++
	}

	if filter.ToolName != nil && *filter.ToolName != "" {
		conditions = append(conditions, fmt.Sprintf("tool_name = $%d", argIndex))
		args = append(args, *filter.ToolName)
		argIndex++
	}

	if filter.RuleID != nil && *filter.RuleID != "" {
		conditions = append(conditions, fmt.Sprintf("rule_id = $%d", argIndex))
		args = append(args, *filter.RuleID)
		argIndex++
	}

	if filter.ScanID != nil && *filter.ScanID != "" {
		conditions = append(conditions, fmt.Sprintf("scan_id = $%d", argIndex))
		args = append(args, *filter.ScanID)
		argIndex++
	}

	if filter.FilePath != nil && *filter.FilePath != "" {
		conditions = append(conditions, fmt.Sprintf("file_path ILIKE $%d", argIndex))
		args = append(args, wrapLikePattern(*filter.FilePath))
		argIndex++
	}

	// Full-text search across title, description, and file path. The service
	// sets this from the ?search= param; previously it was silently ignored.
	// A description people wrote by hand counts only where nothing in it is
	// hidden on read: a match would tell that a value is there.
	if filter.Search != nil && *filter.Search != "" {
		conditions = append(conditions, fmt.Sprintf(
			"(title ILIKE $%d OR %s OR file_path ILIKE $%d)",
			argIndex, vulnerability.DescriptionMatchSQL(placeholder(argIndex), "findings.tenant_id"), argIndex))
		args = append(args, wrapLikePattern(*filter.Search))
		argIndex++
	}

	// Pentest campaign filter
	if filter.PentestCampaignID != nil {
		conditions = append(conditions, fmt.Sprintf("pentest_campaign_id = $%d", argIndex))
		args = append(args, filter.PentestCampaignID.String())
		argIndex++
	}

	// Pentest campaign visibility filter: restrict findings to a set of campaigns
	// the caller has access to. Empty slice means "no campaigns" → return nothing.
	if filter.PentestCampaignIDs != nil {
		if len(filter.PentestCampaignIDs) == 0 {
			conditions = append(conditions, "FALSE")
		} else {
			placeholders := make([]string, len(filter.PentestCampaignIDs))
			for i, id := range filter.PentestCampaignIDs {
				placeholders[i] = fmt.Sprintf("$%d", argIndex)
				args = append(args, id.String())
				argIndex++
			}
			conditions = append(conditions, fmt.Sprintf("pentest_campaign_id IN (%s)", strings.Join(placeholders, ",")))
		}
	}

	// Pentest findings of campaigns kept away from AI applications: a TLP
	// outside the allowed levels, or AI assistants turned off.
	if filter.PentestAIAllowTLP != nil {
		args = append(args, pq.StringArray(filter.PentestAIAllowTLP))
		conditions = append(conditions, vulnerability.PentestAITLPSQL(fmt.Sprintf("$%d", argIndex)))
		argIndex++
	}

	// Pentest campaign membership visibility filter (single SQL subquery).
	// Preferred over PentestCampaignIDs when caller has a user ID — lets the
	// PG planner pick the cheapest join strategy. Requires filter.TenantID set.
	if filter.PentestCampaignMemberUserID != nil && filter.TenantID != nil {
		userIdx := argIndex
		tenantIdx := argIndex + 1
		args = append(args, filter.PentestCampaignMemberUserID.String(), filter.TenantID.String())
		argIndex += 2
		conditions = append(conditions, campaignaccess.FindingVisibleSQL(
			"findings", fmt.Sprintf("$%d", tenantIdx), fmt.Sprintf("$%d", userIdx)))
	}

	// Pentest membership visibility for the GENERIC findings surface: show
	// non-pentest findings to everyone, but pentest findings only to members
	// of their campaign. Closes the same-tenant exposure where any user with
	// findings:read could read pentest evidence by filtering source=pentest.
	if filter.PentestMemberOrNonPentestUserID != nil && filter.TenantID != nil {
		userIdx := argIndex
		tenantIdx := argIndex + 1
		args = append(args, filter.PentestMemberOrNonPentestUserID.String(), filter.TenantID.String())
		argIndex += 2
		conditions = append(conditions, "(source != 'pentest' OR "+campaignaccess.FindingVisibleSQL(
			"findings", fmt.Sprintf("$%d", tenantIdx), fmt.Sprintf("$%d", userIdx))+")")
	}

	// RelatedToUserID: "assigned to / owned by me" — a finding is the user's when
	// they are the direct assignee, OR they are a primary or secondary owner of
	// its asset (asset_owners, the one owner model), OR
	// they are a member of a group the finding is assigned to. Same relatedness
	// predicate the finding-groups endpoint uses (finding_group_repository), now
	// available on the flat list so a scoped user can pull up "my work". Tenant
	// is passed explicitly (the outer query is a bare `findings` scan, no alias),
	// so the subqueries don't rely on an outer correlation.
	if filter.RelatedToUserID != nil && filter.TenantID != nil {
		uIdx := argIndex
		tIdx := argIndex + 1
		args = append(args, filter.RelatedToUserID.String(), filter.TenantID.String())
		argIndex += 2
		conditions = append(conditions, fmt.Sprintf(`(
			assigned_to = $%[1]d
			OR asset_id IN `+assetsOwnedByUserSQL("$%[1]d", "$%[2]d")+`
			OR id IN (
				SELECT fga.finding_id
				FROM finding_group_assignments fga
				JOIN group_members gm ON gm.group_id = fga.group_id
				JOIN groups g ON g.id = fga.group_id
				WHERE fga.tenant_id = $%[2]d AND gm.user_id = $%[1]d AND g.is_active = true
			)
		)`, uIdx, tIdx))
	}

	// A solution family: the findings sharing one remediation key, pentest
	// findings excluded (the same set FindingRemediationKeyRepository counts).
	if filter.RemediationKey != nil {
		conditions = append(conditions, fmt.Sprintf(
			`source <> 'pentest' AND EXISTS (SELECT 1 FROM finding_remediation_keys frk WHERE frk.finding_id = findings.id AND frk.tenant_id = findings.tenant_id AND frk.remediation_key = $%d)`,
			argIndex))
		args = append(args, *filter.RemediationKey)
		argIndex++
	}

	// Layer 2: Data Scope - only findings on the user's in-scope assets. Fail
	// closed: a user with no scope row sees no finding, and a user scope
	// without a tenant matches nothing.
	if filter.DataScopeUserID != nil {
		if filter.TenantID == nil {
			conditions = append(conditions, "FALSE")
		} else {
			// argIndex not incremented — this is the last block that consumes it.
			// The assignee of a finding sees it too (filterspec.AssigneeScopeSQL).
			cond, scopeArgs := filterspec.AssigneeScopeSQL("asset_id", "assigned_to", &shared.DataScope{TenantID: *filter.TenantID,
				UserID: *filter.DataScopeUserID, Unrestricted: filter.DataScopeUnrestricted}, argIndex)
			args = append(args, scopeArgs...)
			conditions = append(conditions, cond)
		}
	}

	return strings.Join(conditions, " AND "), args
}

// AutoReopenByFingerprintsBatch reopens, in one statement, every finding a scan
// re-detected that had been closed as fixed — status resolved or verified,
// whether auto-resolved (resolution = 'auto_fixed') or resolved by a person.
// Deliberate dispositions (false positive, accepted, duplicate, suppressed) are
// other statuses and are NEVER reopened; neither is a finding closed as
// mitigated (closure_reason = 'mitigated'): detection does not reopen it.
//
// The reopen clears resolution, the closure and resolved_by on the row, so
// it returns what they were (read under the row lock, in the same statement):
// the regression's activity entry keeps who resolved the finding and how
// (RFC-039 §6.5). A finding resolved at or after observedAt is left alone: the
// report is older than the fix. Returns fingerprint -> reopened finding.
func (r *FindingRepository) AutoReopenByFingerprintsBatch(ctx context.Context, tenantID shared.ID, fingerprints []string, observedAt time.Time) (map[string]vulnerability.ReopenedFinding, error) {
	result := make(map[string]vulnerability.ReopenedFinding)

	if len(fingerprints) == 0 {
		return result, nil
	}

	// Each reopen writes its auto_reopened timeline entry in the same
	// transaction (the scan behind it comes from the context's evidence).
	// A write conflict rolls the transaction back and runs it again.
	err := retryWriteConflict(ctx, func() error {
		clear(result)
		return r.autoReopenTx(ctx, autoReopenQuery, tenantID, fingerprints, observedAt, result)
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// everTriagedSQL is true for a finding someone worked on: it has an assignee,
// or its timeline shows a move to confirmed, in_progress or fix_applied. A
// finding no one touched reopens as new; a triaged one as confirmed (it keeps
// the triage decision that it is real).
const everTriagedSQL = `(assigned_to IS NOT NULL OR EXISTS (
			SELECT 1 FROM finding_activities fa
			WHERE fa.tenant_id = findings.tenant_id AND fa.finding_id = findings.id
				AND fa.changes->>'new_status' IN ('confirmed', 'in_progress', 'fix_applied')))`

// seenAfterClosedSQL: a report observed before the finding was resolved is
// stale: it shows what was there then, not whether the fix held.
const seenAfterClosedSQL = `(resolved_at IS NULL OR resolved_at < $4)`

// autoReopenSQL is the reopen statement: ctes come before its own, and
// sighted says when a report counts as seeing the finding after it was closed.
func autoReopenSQL(ctes, sighted string) string {
	return `
		WITH ` + ctes + `prev AS (
			SELECT id, status, resolution, closure_reason, verification, resolved_by, resolved_at,
				finding_reopen_class(findings, $3::double precision) AS reopen_class,
				CASE WHEN ` + everTriagedSQL + ` THEN 'confirmed' ELSE 'new' END AS reopen_to
			FROM findings
			WHERE tenant_id = $1
				AND (fingerprint = ANY($2)
					OR id IN (SELECT d.duplicate_of FROM findings d
						WHERE d.tenant_id = $1 AND d.fingerprint = ANY($2) AND d.status = 'duplicate'
							AND d.duplicate_of IS NOT NULL AND d.asset_id = findings.asset_id))
				AND status IN ` + regressionReopenFromSQL + `
				-- Status decides: only a resolved row reopens (dispositions are
				-- other statuses). The free-text resolution note is not read.
				-- A closure recorded as mitigated (a compensating control) is not
				-- reopened by detection: the scanner still sees the issue behind
				-- the control. Validation re-checks the control.
				AND closure_reason IS DISTINCT FROM 'mitigated'
				-- A finding the organization's VEX statement marks fixed stays
				-- resolved while the statement stands (it is withdrawn on edit,
				-- delete or expiry, which reopens it).
				AND NOT (status = 'resolved' AND verification = 'vex_statement' AND vex_statement_id IS NOT NULL)
				AND ` + sighted + `
			-- The global lock order of findings rows (finding_lock_order.go).
			ORDER BY ` + findingLockOrderSQL + `
			FOR NO KEY UPDATE
		)
		UPDATE findings f
		SET status = prev.reopen_to,
			resolution = NULL,
			closure_reason = NULL,
			verification = NULL,
			resolved_at = NULL,
			resolved_by = NULL,
			updated_at = NOW()
		FROM prev
		WHERE f.id = prev.id
		RETURNING f.id, f.fingerprint, prev.status, prev.resolution, prev.closure_reason, prev.verification, prev.resolved_by, prev.resolved_at, prev.reopen_to, prev.reopen_class
`
}

var (
	// The reopen target "new" is a platform move only for a resolved finding;
	// checked against the lifecycle when the package loads.
	_ = platformFromSQL(vulnerability.FindingStatusNew, vulnerability.FindingStatusResolved)

	// $1 tenant, $2 fingerprints, $3 the flap window in seconds, $4 when the
	// report's source observed the findings. A duplicate
	// reported again reopens the finding it was folded into (same asset),
	// never the duplicate itself (its status is not resolved).
	autoReopenQuery = autoReopenSQL("", seenAfterClosedSQL)

	// What the timeline says per class of reopen.
	autoReopenTransition = findingTransition{
		ActivityType: "auto_reopened", Source: "auto", ActorType: "scanner", ActorName: "system: scan detected it again",
		SeenAgainWindowSecs: vulnerability.SeenAgainWindow.Seconds(),
		ReasonByReopenClass: map[string]string{
			string(vulnerability.ReopenVerifiedRegression): "regression_detected_again",
			string(vulnerability.ReopenRegression):         "regression_detected_again",
			string(vulnerability.ReopenSeenAgain):          "seen_again",
		},
		MessageByReopenClass: map[string]string{
			string(vulnerability.ReopenVerifiedRegression): "Seen again after a verified fix: the fix did not hold",
			string(vulnerability.ReopenRegression):         "Seen again after it was closed as fixed",
			string(vulnerability.ReopenSeenAgain):          "Seen again shortly after an automatic close: not counted as a regression",
		},
	}
)

// MarkDuplicateTargetsSeen records the scan as the latest sighting of the
// findings that the given fingerprints (duplicates a scan reported again) were
// folded into, on the same asset, so the target is not auto-resolved while its
// duplicate is still reported. A duplicate is never touched. Tenant-scoped.
func (r *FindingRepository) MarkDuplicateTargetsSeen(ctx context.Context, tenantID shared.ID, fingerprints []string, scanID, toolName string) (int64, error) {
	if len(fingerprints) == 0 {
		return 0, nil
	}
	query := `
		WITH ` + findingLockCTE("findings f", `f.tenant_id = $2 AND f.status <> 'duplicate'
				AND f.id IN (SELECT d.duplicate_of FROM findings d
					WHERE d.tenant_id = $2 AND d.fingerprint = ANY($3) AND d.status = 'duplicate'
						AND d.duplicate_of IS NOT NULL AND d.asset_id = f.asset_id)`) + `
		UPDATE findings f
		SET scan_id = CASE WHEN ` + seenLaterSQL("f", "$5") + ` THEN f.scan_id ELSE $1 END,
			updated_at = NOW(), last_seen_at = GREATEST(f.last_seen_at, COALESCE($5::timestamptz, NOW())), observation_state = 'present',
			last_seen_tool = CASE WHEN ` + seenLaterSQL("f", "$5") + ` THEN f.last_seen_tool ELSE COALESCE(NULLIF($4, ''), f.last_seen_tool) END
		FROM locked l
		WHERE f.id = l.locked_id AND f.tenant_id = $2`
	var res sql.Result
	err := retryWriteConflict(ctx, func() error {
		var execErr error
		res, execErr = r.db.ExecContext(ctx, query, scanID, tenantID.String(), pq.Array(fingerprints), toolName, oldReportTime(ctx))
		return execErr
	})
	if err != nil {
		return 0, fmt.Errorf("mark duplicate targets seen: %w", err)
	}
	return res.RowsAffected()
}

// autoReopenTx runs the reopen of AutoReopenByFingerprintsBatch in one
// transaction and records each reopened finding in result.
func (r *FindingRepository) autoReopenTx(ctx context.Context, query string, tenantID shared.ID, fingerprints []string, observedAt time.Time, result map[string]vulnerability.ReopenedFinding, more ...any) error {
	return r.db.withFindingTransition(ctx, autoReopenTransition, func(tx *sql.Tx) error {
		if len(more) > 0 {
			// The statement for a CI run is large enough to be JIT-compiled:
			// seconds of compiling for a few milliseconds of work.
			if _, err := tx.ExecContext(ctx, `SET LOCAL jit = off`); err != nil {
				return fmt.Errorf("set jit: %w", err)
			}
		}
		rows, err := tx.QueryContext(ctx, query, append([]any{tenantID.String(), pq.Array(fingerprints), vulnerability.SeenAgainWindow.Seconds(), observedAt}, more...)...)
		if err != nil {
			return fmt.Errorf("failed to batch auto-reopen findings: %w", err)
		}
		defer rows.Close()

		for rows.Next() {
			var (
				idStr, fp, prevStatus, reopenTo, class      string
				resolution, reason, verified, resolvedByStr sql.NullString
				resolvedAt                                  sql.NullTime
			)
			if err := rows.Scan(&idStr, &fp, &prevStatus, &resolution, &reason, &verified, &resolvedByStr, &resolvedAt, &reopenTo, &class); err != nil {
				return fmt.Errorf("failed to scan reopened finding: %w", err)
			}
			id, err := shared.IDFromString(idStr)
			if err != nil {
				continue
			}
			rf := vulnerability.ReopenedFinding{
				Class:                 vulnerability.ReopenClass(class),
				ReopenedTo:            vulnerability.FindingStatus(reopenTo),
				ID:                    id,
				Fingerprint:           fp,
				PreviousStatus:        vulnerability.FindingStatus(prevStatus),
				PreviousResolution:    resolution.String,
				PreviousClosureReason: reason.String,
				PreviousVerification:  verified.String,
			}
			if resolvedByStr.Valid {
				if by, err := shared.IDFromString(resolvedByStr.String); err == nil {
					rf.PreviousResolvedBy = &by
				}
			}
			if resolvedAt.Valid {
				at := resolvedAt.Time
				rf.PreviousResolvedAt = &at
			}
			result[fp] = rf
		}

		return rows.Err()
	})
}

// ExpireFeatureBranchFindings marks stale feature branch findings stale
// (observation_state): not seen for a configurable period on a non-default
// branch is stale, not fixed (research 18 F7, owner decision O2), so the
// finding keeps its status, is never counted as fixed and its SLA keeps
// running. A sighting makes it present again.
// Uses JOIN with repository_branches to determine default branch status.
func (r *FindingRepository) ExpireFeatureBranchFindings(ctx context.Context, tenantID shared.ID, defaultExpiryDays int) (int64, error) {
	// Expire findings that:
	// 1. Have a branch_id linked to a non-default branch (via repository_branches.is_default = false)
	// 2. The branch allows expiry (keep_when_inactive = false)
	// 3. Have active status (new, open)
	// 4. Have not been seen for the configured expiry period (per-branch or default)
	// The status stays: the finding is marked stale (observation_state).
	query := `
		UPDATE findings f
		SET observation_state = 'stale',
			updated_at = NOW()
		FROM repository_branches rb
		WHERE f.tenant_id = $1
			AND f.branch_id = rb.id
			AND rb.is_default = false
			AND rb.keep_when_inactive = false
			AND f.status IN ` + branchExpiryFromSQL + `
			AND f.observation_state = 'present'
			AND f.last_seen_at < NOW() - make_interval(days => COALESCE(rb.retention_days, $2))
	`

	affected, err := r.db.execWithTransition(ctx, findingTransition{
		Source: "branch_expiry", Reason: "branch_expired", ActorName: "system: feature branch expiry",
		Message: "Not seen on its feature branch for the branch's retention period: stale, not fixed",
	}, query, tenantID.String(), defaultExpiryDays)
	if err != nil {
		return 0, fmt.Errorf("failed to expire feature branch findings: %w", err)
	}

	// Branch-only findings no live branch still shows
	// (docs/architecture/branch-only-findings.md).
	gone, err := r.expireBranchOnlyFindings(ctx, tenantID, defaultExpiryDays)
	if err != nil {
		return affected, err
	}

	return affected + gone, nil
}

// CountBySeverityForScan returns the count of findings grouped by severity for a scan.
// Used for quality gate evaluation.
func (r *FindingRepository) CountBySeverityForScan(ctx context.Context, tenantID shared.ID, scanID string) (vulnerability.SeverityCounts, error) {
	var counts vulnerability.SeverityCounts

	query := `
		SELECT
			COALESCE(SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END), 0) AS critical,
			COALESCE(SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END), 0) AS high,
			COALESCE(SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END), 0) AS medium,
			COALESCE(SUM(CASE WHEN severity = 'low' THEN 1 ELSE 0 END), 0) AS low,
			COALESCE(SUM(CASE WHEN severity IN ` + vulnerability.InformationalSeveritiesSQL + ` THEN 1 ELSE 0 END), 0) AS info,
			COUNT(*) AS total
		FROM findings
		WHERE tenant_id = $1 AND scan_id = $2 AND ` + vulnerability.OpenStatusSQL("status") + `
	`

	err := r.db.QueryRowContext(ctx, query, tenantID.String(), scanID).Scan(
		&counts.Critical,
		&counts.High,
		&counts.Medium,
		&counts.Low,
		&counts.Info,
		&counts.Total,
	)

	if err != nil {
		return counts, fmt.Errorf("failed to count findings by severity: %w", err)
	}

	return counts, nil
}

// ExistsByIDs checks which finding IDs exist in the database.
// Returns a map of finding ID -> exists boolean.
// Security: Requires tenantID to prevent cross-tenant data access.
// Used for batch validation in bulk operations (e.g., bulk AI triage).
func (r *FindingRepository) ExistsByIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]bool, error) {
	if len(ids) == 0 {
		return make(map[shared.ID]bool), nil
	}

	// Initialize result map with all IDs as false
	result := make(map[shared.ID]bool, len(ids))
	for _, id := range ids {
		result[id] = false
	}

	// Convert IDs to strings for query
	idStrings := make([]string, len(ids))
	for i, id := range ids {
		idStrings[i] = id.String()
	}

	query := `
		SELECT id FROM findings
		WHERE tenant_id = $1 AND id = ANY($2)
	`

	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), pq.Array(idStrings))
	if err != nil {
		return nil, fmt.Errorf("failed to check finding IDs: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var idStr string
		if err := rows.Scan(&idStr); err != nil {
			return nil, fmt.Errorf("failed to scan finding ID: %w", err)
		}
		id, err := shared.IDFromString(idStr)
		if err == nil {
			result[id] = true
		}
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows iteration error: %w", err)
	}

	return result, nil
}

// GetByFingerprintsBatch retrieves multiple findings by their fingerprints in a single query.
// Returns a map of fingerprint -> *Finding for all found findings.
// Security: Requires tenantID to enforce tenant isolation.
func (r *FindingRepository) GetByFingerprintsBatch(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]*vulnerability.Finding, error) {
	if len(fingerprints) == 0 {
		return make(map[string]*vulnerability.Finding), nil
	}

	// Use enrichment-optimized query (no correlated subquery for has_data_flow)
	// since callers of this method don't need the data flow flag.
	query := r.selectQueryForEnrichment() + " WHERE tenant_id = $1 AND fingerprint = ANY($2)"

	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), pq.Array(fingerprints))
	if err != nil {
		return nil, fmt.Errorf("failed to query findings by fingerprints: %w", err)
	}
	defer rows.Close()

	result := make(map[string]*vulnerability.Finding, len(fingerprints))
	for rows.Next() {
		finding, err := r.scanFindingFromRows(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan finding: %w", err)
		}
		result[finding.Fingerprint()] = finding
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating findings: %w", err)
	}

	return result, nil
}

// selectQueryForEnrichment returns a SELECT query without the correlated subquery
// for has_data_flow. This avoids N+1 subqueries when batch-loading findings
// purely for enrichment purposes (where we don't need the data flow flag).
func (r *FindingRepository) selectQueryForEnrichment() string {
	return `
		SELECT id, tenant_id, vulnerability_id, asset_id, branch_id, component_id, source,
			tool_name, tool_id, tool_version, rule_id, rule_name, file_path, start_line, end_line,
			start_column, end_column, snippet, context_snippet, context_start_line,
			title, description, message,
			severity, cvss_score, cvss_vector, cve_id, cwe_ids, owasp_ids, tags,
			status, resolution, closure_reason, verification, observation_state, validation_outcome, sub_status_id, resolved_at, resolved_by,
			assigned_to, assigned_at, assigned_by,
			verified_at, verified_by,
			sla_deadline, sla_status,
			first_detected_at, last_seen_at, first_detected_branch, first_detected_commit, last_seen_branch, last_seen_commit,
			related_issue_url, related_pr_url,
			duplicate_of, duplicate_count, comments_count,
			acceptance_expires_at,
			scan_id, fingerprint, sensor_id, metadata, pentest_campaign_id, created_at, updated_at,
			confidence, impact, likelihood, vulnerability_class, subcategory,
			baseline_state, kind, rank, occurrence_count, correlation_id,
			partial_fingerprints, related_locations, stacks, attachments, work_item_uris, hosted_viewer_uri,
			exposure_vector, is_network_accessible, is_internet_accessible, attack_prerequisites,
			epss_score, epss_percentile, is_in_kev, kev_due_date,
			priority_class, priority_class_reason, priority_class_override, priority_class_overridden_by, priority_class_overridden_at,
			is_reachable, reachable_from_count,
			remediation_type, estimated_fix_time, fix_complexity, remedy_available,
			data_exposure_risk, reputational_impact, compliance_impact,
			remediation, created_by, ingest_channel,
			` + findingTypeColumnsSQL + `,
			` + findingNetworkColumnsSQL + `,
			` + findingScannerColumnsSQL + `,
			` + findingSeverityColumnsSQL + `,
			branch_only, asset_out_of_scope, row_version, sla_kev_capped, ` + findingPracticeColumnsSQL + `,
			` + findingVerificationColumnsSQL + `,
			decision_seen_count, decision_last_seen_at, ` + detailOriginsColumn + `,
			` + findingExploitFeedColumnsSQL + `,
			FALSE AS has_data_flow
		FROM findings
	`
}

// enrichColumnsPerRow is the number of columns per finding in the batch enrichment VALUES clause.
const enrichColumnsPerRow = 69

// enrichWhereColumns is the number of leading enrichColumnDefs used in WHERE.
const enrichWhereColumns = 3

// enrichBatchChunkSize caps rows per batch UPDATE; forEachStatementChunk lowers
// it to what fits under PostgreSQL's bind-parameter limit (65535/75 = 873).
const enrichBatchChunkSize = 1000

// enrichColumnDef defines a column name and its PostgreSQL type for VALUES clause casting.
type enrichColumnDef struct {
	name   string
	pgType string
}

// enrichColumnDefs defines the column order for batch enrichment VALUES clause.
// The first enrichWhereColumns (id, tenant_id, row_version) are used in WHERE,
// the rest are SET columns.
//
// The SET columns are only those EnrichFrom merges from a sighting. Columns
// other writers own are never written here, because the row was read before
// the merge and writing them back would revert a concurrent change: EPSS and
// KEV (threat-intel refresh), the priority class, its reason and an AI agent's
// override, reachability (the priority worker) and the SLA deadline and status
// (the SLA applier). The row_version predicate catches the rest: a row that
// moved after it was read is re-read and merged again.
//
//nolint:gochecknoglobals // Package-level column definitions for batch enrichment query builder
var enrichColumnDefs = []enrichColumnDef{
	{"id", "uuid"},
	{"tenant_id", "uuid"},
	{"row_version", "bigint"},
	{"title", "text"},
	{"description", "text"},
	{"snippet", "text"},
	{"message", "text"},
	{"severity", "text"},
	{"cvss_score", "float8"},
	{"cvss_vector", "text"},
	{"cve_id", "text"},
	{"rule_id", "text"},
	{"rule_name", "text"},
	{"cwe_ids", "text[]"},
	{"owasp_ids", "text[]"},
	{"tags", "text[]"},
	{"metadata", "jsonb"},
	{"updated_at", "timestamptz"},
	{"last_seen_at", "timestamptz"},
	{"first_detected_at", "timestamptz"},
	{"first_detected_reported_at", "timestamptz"},
	{"scan_id", "text"},
	{"confidence", "int"},
	{"impact", "text"},
	{"likelihood", "text"},
	{"vulnerability_class", "text[]"},
	{"subcategory", "text[]"},
	{"rank", "float8"},
	{"occurrence_count", "int"},
	{"correlation_id", "text"},
	{"partial_fingerprints", "jsonb"},
	{"related_locations", "jsonb"},
	{"stacks", "jsonb"},
	{"attachments", "jsonb"},
	{"work_item_uris", "text[]"},
	{"hosted_viewer_uri", "text"},
	{"exposure_vector", "text"},
	{"is_network_accessible", "boolean"},
	{"is_internet_accessible", "boolean"},
	{"attack_prerequisites", "text"},
	{"remediation_type", "text"},
	{"estimated_fix_time", "int"},
	{"fix_complexity", "text"},
	{"remedy_available", "boolean"},
	{"data_exposure_risk", "text"},
	{"reputational_impact", "boolean"},
	{"compliance_impact", "text[]"},
	{"remediation", "jsonb"},
	{"file_path", "text"},
	{"start_line", "int"},
	{"end_line", "int"},
	{"start_column", "int"},
	{"end_column", "int"},
	{"last_seen_tool", "text"},
	{"network_port", "int"},
	{"network_transport", "text"},
	{"network_service", "text"},
	{"family", "text"},
	{"exploit_available", "boolean"},
	{"vpr_score", "numeric"},
	{"cvss_version", "text"},
	{"cve_ids", "text[]"},
	{"patch_published_at", "timestamptz"},
	{"last_seen_branch", "text"},
	{"last_seen_commit", "text"},
	// A secret finding's typed document: a later scan fills a preview the
	// stored one lacks (EnrichFrom, enrichSecretFields). Other types send NULL
	// and keep theirs.
	{"type_details", "jsonb"},
	// The lines around the reported ones, sent only when they change (up to
	// 16 KiB each); NULL keeps the stored ones.
	{"context_snippet", "text"},
	{"context_start_line", "int"},
	// The marks a person's older edits or a first replacement got.
	{detailOriginsColumn, "jsonb"},
}

// EnrichBatchByFingerprints enriches existing findings with new scan data using domain EnrichFrom() rules.
// It locks the stored rows, merges each sighting into the row it read under
// the lock and batch updates the enrichable columns with a chunked
// VALUES-based UPDATE (1 query per chunk instead of N individual UPDATEs),
// all in one transaction. Protected fields (status, resolution, assigned_to,
// etc.) are never modified.
//
// Concurrent uploads of the same findings (CI re-runs, matrix jobs) used to
// read the rows, merge outside any lock and write back with a row_version
// check: every writer but one lost the race, the retries ran out, and the
// rest of the batch fell back to a sighting-only update or failed with a
// deadlock (the rows were locked in plan order). Locking the rows in the
// global order (finding_lock_order.go) before the read makes concurrent
// writers queue on the same order: none can change a row between this read
// and this write, and none can deadlock with another enrichment, the upsert
// of new findings or any other batched finding write. A deadlock or serialization failure that
// still happens (another code path) rolls the transaction back and it runs
// again (retryWriteConflict).
//
// Returns the count of enriched findings. On error the returned
// *vulnerability.EnrichIncompleteError lists the fingerprints whose sighting
// did not land, so the caller records only those.
func (r *FindingRepository) EnrichBatchByFingerprints(ctx context.Context, tenantID shared.ID, newFindings []*vulnerability.Finding, scanID string) (int64, error) {
	if len(newFindings) == 0 {
		return 0, nil
	}

	fingerprints := make([]string, 0, len(newFindings))
	newByFP := make(map[string]*vulnerability.Finding, len(newFindings))
	for _, f := range newFindings {
		fp := f.Fingerprint()
		if _, dup := newByFP[fp]; !dup {
			fingerprints = append(fingerprints, fp)
		}
		newByFP[fp] = f
	}

	// The row_version predicate stays as a guard: a row that still moved
	// between the locked read and the write (it cannot under the lock) is
	// read and merged again (bounded).
	var totalEnriched int64
	pending := fingerprints
	for attempt := 0; attempt < vulnerability.FindingWriteAttempts && len(pending) > 0; attempt++ {
		if r.afterEnrichLoad != nil {
			r.afterEnrichLoad(attempt)
		}
		var (
			written int64
			lost    []string
		)
		err := retryWriteConflict(ctx, func() error {
			var txErr error
			written, lost, txErr = r.enrichOnce(ctx, tenantID, pending, newByFP)
			return txErr
		})
		if err != nil {
			return totalEnriched, &vulnerability.EnrichIncompleteError{Fingerprints: pending, Err: err}
		}
		totalEnriched += written
		pending = lost
	}
	if len(pending) > 0 {
		return totalEnriched, &vulnerability.EnrichIncompleteError{Fingerprints: pending,
			Err: fmt.Errorf("enrich %d findings: %w", len(pending), vulnerability.ErrFindingConflict)}
	}
	return totalEnriched, nil
}

// enrichLockedSelectSQL reads the findings an enrichment merges into and
// locks them in the global order of findings rows (finding_lock_order.go).
func (r *FindingRepository) enrichLockedSelectSQL() string {
	return r.selectQueryForEnrichment() + `
		WHERE tenant_id = $1 AND fingerprint = ANY($2)
		ORDER BY ` + findingLockOrderSQL + `
		FOR NO KEY UPDATE`
}

// loadLockedForEnrich reads the stored findings of the fingerprints under a
// row lock taken in the global order (enrichLockedSelectSQL).
func (r *FindingRepository) loadLockedForEnrich(ctx context.Context, tx *sql.Tx, tenantID shared.ID, fingerprints []string) ([]*vulnerability.Finding, error) {
	rows, err := tx.QueryContext(ctx, r.enrichLockedSelectSQL(), tenantID.String(), pq.Array(fingerprints))
	if err != nil {
		return nil, fmt.Errorf("failed to load existing findings for enrichment: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var existing []*vulnerability.Finding
	for rows.Next() {
		f, scanErr := r.scanFindingFromRows(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("failed to scan finding: %w", scanErr)
		}
		existing = append(existing, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating findings: %w", err)
	}
	return existing, nil
}

// enrichOnce locks and reads the stored findings of the given fingerprints,
// merges each new sighting into the row read with it and writes the merged
// rows, in one transaction. It returns how many rows landed and the
// fingerprints whose row moved after it was read.
func (r *FindingRepository) enrichOnce(ctx context.Context, tenantID shared.ID, fingerprints []string, newByFP map[string]*vulnerability.Finding) (int64, []string, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to begin enrichment transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := setLocalStatementTimeout(ctx, tx, timeoutBatch); err != nil {
		return 0, nil, err
	}

	// Rows come back locked, in the global order; the write keeps that order.
	existing, err := r.loadLockedForEnrich(ctx, tx, tenantID, fingerprints)
	if err != nil {
		return 0, nil, err
	}

	if err := r.adoptClassificationHistory(ctx, tx, tenantID, existing, newByFP); err != nil {
		return 0, nil, err
	}

	// Rows are written in one of two shapes: with their documents (metadata
	// and remediation), or without them when the sighting changed neither. A
	// statement that does not name those columns does not rewrite them and
	// does not run the triggers that watch them.
	var withDocs, withoutDocs [][]interface{}
	replaced, tools := map[string]*vulnerability.ScoreReplacement{}, map[string]string{}
	fpByID := make(map[string]string, len(existing))
	moved := make(map[string]string) // finding id -> package version it is linked to now
	for _, f := range existing {
		newData, ok := newByFP[f.Fingerprint()]
		if !ok {
			continue
		}
		linked := f.ComponentID()
		before, docErr := enrichDocuments(f)
		if docErr != nil {
			return 0, nil, fmt.Errorf("failed to read documents of %s: %w", f.Fingerprint(), docErr)
		}
		f.EnrichFrom(newData)
		if now := f.ComponentID(); now != nil && (linked == nil || *linked != *now) {
			moved[f.ID().String()] = now.String()
		}
		args, argErr := collectEnrichArgs(f)
		if argErr != nil {
			return 0, nil, fmt.Errorf("failed to collect enrich args for %s: %w", f.Fingerprint(), argErr)
		}
		after, docErr := enrichDocuments(f)
		if docErr != nil {
			return 0, nil, fmt.Errorf("failed to read documents of %s: %w", f.Fingerprint(), docErr)
		}
		if bytes.Equal(before, after) {
			for i, col := range enrichColumnDefs {
				if enrichDocumentColumns[col.name] {
					args[i] = nil // not written, so not sent
				}
			}
			withoutDocs = append(withoutDocs, args)
		} else {
			withDocs = append(withDocs, args)
		}
		fpByID[f.ID().String()] = f.Fingerprint()
		if s := f.FirstScoreReplacement(); s != nil {
			replaced[f.ID().String()], tools[f.ID().String()] = s, newData.ToolName()
		}
	}
	if len(fpByID) == 0 {
		return 0, nil, nil
	}

	landed := make(map[string]bool, len(fpByID))
	if err := writeEnriched(ctx, tx, withDocs, false, landed); err != nil {
		return 0, nil, err
	}
	if err := writeEnriched(ctx, tx, withoutDocs, true, landed); err != nil {
		return 0, nil, err
	}

	if err := recordScoreReplacements(ctx, tx, tenantID, replaced, tools, landed); err != nil {
		return 0, nil, err
	}
	if err := movePackageLinks(ctx, tx, tenantID, moved, landed); err != nil {
		return 0, nil, err
	}

	if err := tx.Commit(); err != nil {
		return 0, nil, fmt.Errorf("failed to commit enrichment transaction: %w", err)
	}

	var lost []string
	for id, fp := range fpByID {
		if !landed[id] {
			lost = append(lost, fp)
		}
	}
	sort.Strings(lost)
	return int64(len(landed)), lost, nil
}

// enrichDocumentColumns are the columns enrichDocuments reads: a re-sighting
// that changes neither leaves them out of its UPDATE.
var enrichDocumentColumns = map[string]bool{"metadata": true, "remediation": true}

// enrichDocuments is the finding's documents in one canonical form (sorted
// keys), to tell whether a merge changed them.
func enrichDocuments(f *vulnerability.Finding) ([]byte, error) {
	raw, err := json.Marshal([]any{f.Metadata(), f.Remediation()})
	if err != nil {
		return nil, err
	}
	var doc any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

// writeEnriched writes merged rows in chunks and records the ids written.
func writeEnriched(ctx context.Context, tx *sql.Tx, args [][]interface{}, keepDocs bool, landed map[string]bool) error {
	if len(args) == 0 {
		return nil
	}
	return forEachStatementChunk(len(args), enrichColumnsPerRow, 0, enrichBatchChunkSize, func(start, end int) error {
		chunk := args[start:end]
		flatArgs := make([]interface{}, 0, len(chunk)*enrichColumnsPerRow)
		for _, row := range chunk {
			flatArgs = append(flatArgs, row...)
		}
		rows, execErr := tx.QueryContext(ctx, buildBatchEnrichQuery(len(chunk), keepDocs), flatArgs...)
		if execErr != nil {
			return fmt.Errorf("failed to batch update enriched findings: %w", execErr)
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if scanErr := rows.Scan(&id); scanErr != nil {
				return fmt.Errorf("enriched finding id: %w", scanErr)
			}
			landed[id] = true
		}
		return rows.Err()
	})
}

// movePackageLinks links the findings whose product was reported with another
// version to that version, for the rows this enrichment wrote and still holds
// locked. It is a statement of its own because naming component_id in an
// UPDATE runs its tenant check on every row, and hardly any row moves.
func movePackageLinks(ctx context.Context, tx *sql.Tx, tenantID shared.ID, moved map[string]string, landed map[string]bool) error {
	ids, versions := make([]string, 0, len(moved)), make([]string, 0, len(moved))
	for id, version := range moved {
		if landed[id] {
			ids, versions = append(ids, id), append(versions, version)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE findings f SET component_id = m.version_id
		FROM unnest($2::uuid[], $3::uuid[]) AS m(id, version_id)
		WHERE f.tenant_id = $1 AND f.id = m.id`,
		tenantID.String(), pq.Array(ids), pq.Array(versions)); err != nil {
		return fmt.Errorf("move package links of enriched findings: %w", err)
	}
	return nil
}

// collectEnrichArgs marshals a single finding into the ordered parameter slice
// matching enrichColumnDefs (id, tenant_id, then the SET columns). The count
// MUST equal enrichColumnsPerRow.
func collectEnrichArgs(f *vulnerability.Finding) ([]interface{}, error) {
	metadata, err := json.Marshal(f.Metadata())
	if err != nil {
		return nil, fmt.Errorf("failed to marshal metadata: %w", err)
	}
	if len(metadata) > maxJSONSize {
		return nil, fmt.Errorf("metadata JSON too large")
	}

	partialFingerprints, relatedLocations, stacks, attachments, err := marshalFindingSARIFFields(f)
	if err != nil {
		return nil, err
	}

	remediationJSON := marshalRemediation(f.Remediation())
	origins, err := detailOriginsArg(f)
	if err != nil {
		return nil, err
	}

	var contextText, contextStart any
	if text, start, ok := f.TakenContext(); ok {
		contextText, contextStart = text, start
	}

	return append([]interface{}{
		// WHERE columns
		f.ID().String(),
		f.TenantID().String(),
		f.RowVersion(),
		// SET columns
		nullString(f.Title()),
		nullString(f.Description()),
		nullString(f.Snippet()),
		f.Message(),
		// The reported severity after the merge; buildBatchEnrichQuery
		// writes it to severity or, under an AI agent override, to
		// source_severity.
		f.SourceSeverity().String(),
		nullFloat64(f.CVSSScore()),
		nullString(f.CVSSVector()),
		nullString(f.CVEID()),
		nullString(f.RuleID()),
		nullString(f.RuleName()),
		pq.Array(f.CWEIDs()),
		pq.Array(f.OWASPIDs()),
		pq.Array(f.Tags()),
		metadata,
		f.UpdatedAt(),
		f.LastSeenAt(),
		f.FirstDetectedAt(),
		nullTime(f.FirstDetectedReportedAt()),
		nullString(f.ScanID()),
		nullIntPtr(f.Confidence()),
		nullString(f.Impact()),
		nullString(f.Likelihood()),
		pq.Array(f.VulnerabilityClass()),
		pq.Array(f.Subcategory()),
		nullFloat64(f.Rank()),
		f.OccurrenceCount(),
		nullString(f.CorrelationID()),
		partialFingerprints,
		relatedLocations,
		stacks,
		attachments,
		pq.Array(f.WorkItemURIs()),
		nullString(f.HostedViewerURI()),
		nullString(f.ExposureVector().String()),
		f.IsNetworkAccessible(),
		f.IsInternetAccessible(),
		nullString(f.AttackPrerequisites()),
		nullString(f.RemediationType().String()),
		nullIntPtr(f.EstimatedFixTime()),
		nullString(f.FixComplexity().String()),
		f.RemedyAvailable(),
		nullString(f.DataExposureRisk().String()),
		f.ReputationalImpact(),
		pq.Array(f.ComplianceImpact()),
		remediationJSON,
		nullString(f.FilePath()),
		f.StartLine(),
		f.EndLine(),
		f.StartColumn(),
		f.EndColumn(),
		nullString(f.LastSeenTool()),
		// Network location — EnrichFrom fills it first-wins (enrichNetwork).
	}, append(append(findingNetworkArgs(f), findingScannerArgs(f)...),
		// Last sighting's branch and commit (EnrichFrom: latest non-empty).
		nullString(f.LastSeenBranch()), nullString(f.LastSeenCommit()),
		enrichTypeDetails(f), contextText, contextStart, origins)...), nil
}

// enrichTypeDetails is the type_details value a re-sighting writes: a secret
// finding's document, NULL (keep the stored one) for every other type.
func enrichTypeDetails(f *vulnerability.Finding) any {
	if f.FindingType() != vulnerability.FindingTypeSecret {
		return nil
	}
	return typeDetailsDoc(f.TypeDetails())
}

// buildBatchEnrichQuery builds a VALUES-based UPDATE query for the given number of rows.
// Uses type casts on the first row only; PostgreSQL infers types for subsequent rows.
//
// Generated query format:
//
//	UPDATE findings AS f SET title = d.title, description = d.description, ...
//	FROM (VALUES ($1::uuid, $2::uuid, $3::text, ...), ($51, $52, $53, ...), ...)
//	AS d(id, tenant_id, title, description, ...)
//	WHERE f.id = d.id AND f.tenant_id = d.tenant_id AND f.row_version = d.row_version
//	RETURNING f.id
//
// With keepDocs the SET list leaves out enrichDocumentColumns; their places in
// VALUES stay (NULL), so the parameter order is the same.
func buildBatchEnrichQuery(rowCount int, keepDocs bool) string {
	colCount := len(enrichColumnDefs)
	var sb strings.Builder

	// Estimate capacity: ~3000 for SET clause + ~100 per row for VALUES
	sb.Grow(3000 + rowCount*120)

	// A re-sighting makes a stale finding present again (observation.go).
	sb.WriteString("UPDATE findings AS f SET observation_state = 'present', ")

	// SET clause: the columns after the WHERE columns (id, tenant_id, row_version)
	for i := enrichWhereColumns; i < colCount; i++ {
		col := enrichColumnDefs[i].name
		if keepDocs && enrichDocumentColumns[col] {
			continue
		}
		if i > enrichWhereColumns {
			sb.WriteString(", ")
		}
		if col == "severity" {
			// The AI agent's override stands; the row's current override is
			// read here, not the one loaded before the merge.
			sb.WriteString(reportedSeverityMaxSetSQL("f.", "d.severity"))
			continue
		}
		sb.WriteString(col)
		if col == "type_details" {
			sb.WriteString(" = COALESCE(d.type_details, f.type_details)")
			continue
		}
		if col == "context_snippet" {
			sb.WriteString(" = COALESCE(d.context_snippet, f.context_snippet)")
			continue
		}
		if col == "context_start_line" { // it goes with its text
			sb.WriteString(" = CASE WHEN d.context_snippet IS NULL THEN f.context_start_line ELSE d.context_start_line END")
			continue
		}
		if col == "last_seen_at" {
			// Last seen only moves forward: a file observed before the
			// stored sighting (an older scan uploaded later) keeps it.
			sb.WriteString(" = GREATEST(f.last_seen_at, d.last_seen_at)")
			continue
		}
		if col == "first_detected_at" || col == "first_detected_reported_at" {
			// First detection only moves earlier: a producer's earlier
			// first-seen time wins, a later one (or none, NULL) never
			// moves it (LEAST ignores NULL).
			sb.WriteString(" = LEAST(f." + col + ", d." + col + ")")
			continue
		}
		if col == "occurrence_count" {
			// A re-sighting counts one, computed from the row being updated.
			// Writing back the value loaded before the merge (d.occurrence_count)
			// never moved the counter, and two concurrent ingests would each
			// write the same stale value (RFC-043 B10).
			sb.WriteString(" = f.occurrence_count + 1, ")
			sb.WriteString(decisionSightingSetSQL("f"))
			continue
		}
		sb.WriteString(" = d.")
		sb.WriteString(col)
	}

	sb.WriteString(" FROM (VALUES ")

	// VALUES rows with parameter placeholders
	for row := 0; row < rowCount; row++ {
		if row > 0 {
			sb.WriteString(", ")
		}
		sb.WriteByte('(')
		for col := 0; col < colCount; col++ {
			if col > 0 {
				sb.WriteString(", ")
			}
			paramNum := row*colCount + col + 1
			fmt.Fprintf(&sb, "$%d", paramNum)
			// Type casts on first row only so PostgreSQL knows column types
			if row == 0 {
				sb.WriteString("::")
				sb.WriteString(enrichColumnDefs[col].pgType)
			}
		}
		sb.WriteByte(')')
	}

	sb.WriteString(") AS d(")

	// Column aliases for the derived table
	for i, col := range enrichColumnDefs {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(col.name)
	}

	// Optimistic concurrency: a row that moved after it was read is left
	// alone (and re-read by the caller); the ids that landed come back.
	sb.WriteString(") WHERE f.id = d.id AND f.tenant_id = d.tenant_id AND f.row_version = d.row_version RETURNING f.id")

	return sb.String()
}

// CountAutoResolveCandidates counts, for the blinding guard of protocol v2
// (RFC-026 §5.4), the open findings of toolName on assetIDs that a
// default-branch auto-resolve would consider (open) and of those the ones
// not seen in currentScanID that it would resolve (stale), without a branch
// filter, so the guard sees what a resolve would do.
func (r *FindingRepository) CountAutoResolveCandidates(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID, toolName, currentScanID string) (stale, open int, err error) {
	if currentScanID == "" || len(assetIDs) == 0 {
		return 0, 0, nil
	}
	ids := make([]string, len(assetIDs))
	for i, a := range assetIDs {
		ids[i] = a.String()
	}
	err = r.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FILTER (WHERE f.scan_id != $4), COUNT(*)
		FROM findings f
		JOIN repository_branches rb ON rb.id = f.branch_id
		WHERE f.tenant_id = $1
			AND f.asset_id = ANY($2)
			AND f.tool_name = $3
			AND rb.is_default = true
			AND `+autoCloseableSQL("f")+`
			AND f.source NOT IN `+vulnerability.PersonOwnedSourcesSQL,
		tenantID.String(), pq.Array(ids), toolName, currentScanID).Scan(&stale, &open)
	if err != nil {
		return 0, 0, fmt.Errorf("count auto-resolve candidates: %w", err)
	}
	return stale, open, nil
}

// AdoptLegacyFingerprint re-keys the finding stored under legacy to current
// (and records base as its pre-composite base), unless a finding with current
// already exists. Used when a fingerprint recipe gains an input (RFC-043 P0:
// the port of a network finding without a CVE), so the existing row and its
// triage carry over instead of a duplicate appearing. Race-safe: the NOT EXISTS
// guard and the unique index decide; losing a race is not an error.
func (r *FindingRepository) AdoptLegacyFingerprint(ctx context.Context, tenantID shared.ID, legacy, current, base string) (bool, error) {
	if legacy == "" || current == "" || legacy == current {
		return false, nil
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE findings
		SET fingerprint = $3,
			partial_fingerprints = jsonb_set(COALESCE(partial_fingerprints, '{}'::jsonb), '{`+vulnerability.FingerprintBaseKey+`}', to_jsonb($4::text)),
			updated_at = NOW()
		WHERE tenant_id = $1 AND fingerprint = $2
		  AND NOT EXISTS (SELECT 1 FROM findings c WHERE c.tenant_id = $1 AND c.fingerprint = $3)`,
		tenantID.String(), legacy, current, base)
	if err != nil {
		if isUniqueViolation(err) {
			return false, nil
		}
		return false, fmt.Errorf("adopt legacy fingerprint: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
