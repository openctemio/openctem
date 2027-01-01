package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// An AI application files a finding as a false positive only after it read the
// finding's evidence on its own connection (docs/specs/agent-skills.md). The
// gate asks it to read first; it never asks a person for anything.

const (
	// mcpErrEvidenceFirst: the evidence was not read first.
	mcpErrEvidenceFirst = "evidence_first"
	// readMarkTTL is how long a read counts.
	readMarkTTL = 24 * time.Hour
	// toolNameGetFinding reads the evidence.
	toolNameGetFinding = "get_finding"
)

// MCPReadMarks keeps which connection read the evidence of which finding. It
// is shared by the API servers, so that a read on one counts on another.
type MCPReadMarks interface {
	Get(ctx context.Context, key string) (value string, found bool, err error)
	Set(ctx context.Context, key, value string, ttl time.Duration) error
}

// SetReadMarks shares the read marks between API servers. Without it they are
// kept in this process.
func (h *MCPHandler) SetReadMarks(m MCPReadMarks) { h.readMarks = m }

// readMark is one read: ids, a status and a time, never content.
type readMark struct {
	Status string               `json:"status"`
	Read   vulnerability.AIRead `json:"read"`
	At     time.Time            `json:"at"`
}

// readMarkKey holds the organization, the person and the connection: a read
// of another connection, even of the same person, does not count.
func readMarkKey(ctx context.Context, tenantID string, finding shared.ID) string {
	p := middleware.GetMCPPrincipal(ctx)
	return "mcp:read:" + tenantID + ":" + p.UserID + ":" + p.GrantID + ":" + finding.String()
}

// readMarkOf is the mark of this connection for f, found only while the
// status it was read in still holds.
func (h *MCPHandler) readMarkOf(ctx context.Context, tenantID string, f *vulnerability.Finding) (mark readMark, found bool, err error) {
	v, found, err := h.readMarks.Get(ctx, readMarkKey(ctx, tenantID, f.ID()))
	if err != nil || !found {
		return readMark{}, false, err
	}
	if err := json.Unmarshal([]byte(v), &mark); err != nil {
		return readMark{}, false, nil //nolint:nilerr // a mark nobody can read is no mark
	}
	return mark, true, nil
}

// markEvidenceRead records what went out of the evidence of f: whole is what
// was built for this connection, sent what fitted into the answer.
func (h *MCPHandler) markEvidenceRead(ctx context.Context, tenantID string, f *vulnerability.Finding, whole, sent findingdetails.Details) {
	read := evidenceRead(whole, sent)
	if read == "" {
		return
	}
	// An order to AI seen once in this status stays on the mark.
	if read == vulnerability.AIReadEvidence {
		before, found, err := h.readMarkOf(ctx, tenantID, f)
		if len(whole.Suspicious) > 0 || (err == nil && found && before.Status == string(f.Status()) && before.Read == vulnerability.AIReadSuspicious) {
			read = vulnerability.AIReadSuspicious
		}
	}
	v, err := json.Marshal(readMark{Status: string(f.Status()), Read: read, At: time.Now().UTC()})
	if err == nil {
		err = h.readMarks.Set(ctx, readMarkKey(ctx, tenantID, f.ID()), string(v), readMarkTTL)
	}
	if err != nil {
		h.logger.Warn("mcp: record an evidence read", "error", logger.SanitizeError(err))
	}
}

// Names of detail parts that no include value has.
const (
	partAdvice      = "advice"
	partClosingNote = "closing_note"
	partRepository  = "repository"
)

// otherParts are the parts of the details that are not evidence.
var otherParts = []string{
	string(findingdetails.PartDescription), partAdvice, partClosingNote,
	string(findingdetails.PartLocation), partRepository,
	string(findingdetails.PartComments), string(findingdetails.PartHistory),
}

// hasEvidence reports whether any text of the evidence is in d.
func hasEvidence(d findingdetails.Details) bool {
	return slices.ContainsFunc(d.Sent(), func(name string) bool { return !slices.Contains(otherParts, name) })
}

// evidenceRead is what a call that asked for the evidence counts as, "" when
// it does not count and another call can do better.
func evidenceRead(whole, sent findingdetails.Details) vulnerability.AIRead {
	if hasEvidence(sent) {
		return vulnerability.AIReadEvidence
	}
	if hasEvidence(whole) {
		return "" // it did not fit; a larger max_bytes brings it
	}
	read := vulnerability.AIReadNoneStored
	for _, l := range whole.LeftOut {
		if slices.Contains(otherParts, l.Part) {
			continue
		}
		switch l.Reason {
		case findingdetails.ReasonNone:
		case findingdetails.Reason(detailsReasonUnavailable), findingdetails.Reason(detailsReasonTooMany):
			return ""
		default: // held back from this connection, whatever it asks
			read = vulnerability.AIReadNotAvailable
		}
	}
	return read
}

// evidenceFirst refuses to file a finding as a false positive while this
// connection has not read its evidence. It does not refuse where no read is
// possible: details off for the connection or the finding, or the marks
// cannot be looked at.
func (h *MCPHandler) evidenceFirst(ctx context.Context, tenantID string, raw json.RawMessage) *mcpError {
	a, err := parseProposeStatusArgs(raw)
	if err == nil && a.Status != string(vulnerability.FindingStatusFalsePositive) {
		return nil
	}
	var f *vulnerability.Finding
	if err == nil {
		f, err = h.proposalFinding(ctx, tenantID, a.FindingID)
	}
	if err != nil {
		e := classifyMCPError(err)
		return &e
	}
	if f.Status() == vulnerability.FindingStatusFalsePositive || h.detailsRefusal(ctx, f) != "" {
		return nil
	}
	mark, found, err := h.readMarkOf(ctx, tenantID, f)
	if err != nil {
		h.logger.Warn("mcp: look for an evidence read", "error", logger.SanitizeError(err))
		return nil
	}
	if found && mark.Status == string(f.Status()) {
		return nil
	}
	read := fmt.Sprintf(`%s with {"finding_id":%q,"include":[%q]}`, toolNameGetFinding, f.ID().String(), string(findingdetails.PartEvidence))
	again := "then call " + toolNameProposeFindingStatus + " again if the evidence shows that the scanner is wrong."
	e := &mcpError{Code: mcpErrEvidenceFirst, Retryable: true, Message: "Call " + read + ", " + again}
	switch wait := h.detailsReads.wait(detailsKey(ctx), time.Now()); {
	case wait > 0:
		e.RetryAfterSeconds = wait
		e.Message = fmt.Sprintf("The limit of findings read with details is reached. Wait %d seconds, then call %s, %s", wait, read, again)
	case found:
		e.Message = "The finding changed since you read its evidence. Call " + read + ", " + again
	}
	return e
}

// aiReadOf is what an approver is told this connection read of f.
func (h *MCPHandler) aiReadOf(ctx context.Context, tenantID string, f *vulnerability.Finding) vulnerability.AIRead {
	if h.detailsRefusal(ctx, f) != "" {
		return vulnerability.AIReadNotAvailable
	}
	mark, found, err := h.readMarkOf(ctx, tenantID, f)
	if err != nil || !found || mark.Status != string(f.Status()) {
		return vulnerability.AIReadUnknown
	}
	return mark.Read
}

// wait is how many seconds until add lets one through for key, 0 when it does
// now.
func (w *hourWindow) wait(key string, now time.Time) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	if c, ok := w.open[key]; ok && now.Before(c.ends) && c.n >= w.limit {
		return max(1, int(math.Ceil(c.ends.Sub(now).Seconds())))
	}
	return 0
}

// memoryReadMarks keeps the marks in this process.
type memoryReadMarks struct {
	mu    sync.Mutex
	now   func() time.Time
	swept time.Time
	marks map[string]memoryMark
}

type memoryMark struct {
	value string
	ends  time.Time
}

func newMemoryReadMarks() *memoryReadMarks {
	return &memoryReadMarks{now: time.Now, marks: map[string]memoryMark{}}
}

func (m *memoryReadMarks) Get(_ context.Context, key string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.marks[key]
	if !ok || !m.now().Before(v.ends) {
		return "", false, nil
	}
	return v.value, true, nil
}

func (m *memoryReadMarks) Set(_ context.Context, key, value string, ttl time.Duration) error {
	if key == "" {
		return errors.New("mcp: a read mark needs a key")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	// The marks that ended go once a minute, so the map stays small.
	if now.Sub(m.swept) >= time.Minute {
		maps.DeleteFunc(m.marks, func(_ string, v memoryMark) bool { return !now.Before(v.ends) })
		m.swept = now
	}
	m.marks[key] = memoryMark{value: value, ends: now.Add(ttl)}
	return nil
}
