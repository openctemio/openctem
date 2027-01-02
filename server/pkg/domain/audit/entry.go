package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

// ErrEntryRefused: the store refused the content of an entry (a value it
// cannot hold). Trying the same content again cannot succeed.
var ErrEntryRefused = errors.New("the audit entry's content cannot be stored")

// Lengths of the audit_logs columns, in characters.
const (
	maxEntryAction   = 100
	maxEntryType     = 50
	maxEntryResource = 255
	maxEntryName     = 500
	maxEntryEmail    = 255
	maxEntryIP       = 45
	maxEntryRequest  = 100
)

// queuedEntry is an entry waiting in a durable job. It never names the
// organization: that is the job row's.
type queuedEntry struct {
	ID             shared.ID       `json:"id"`
	ActorID        *shared.ID      `json:"actor_id,omitempty"`
	ActorEmail     string          `json:"actor_email,omitempty"`
	ActorIP        string          `json:"actor_ip,omitempty"`
	ActorUserAgent string          `json:"actor_user_agent,omitempty"`
	Action         Action          `json:"action"`
	ResourceType   ResourceType    `json:"resource_type"`
	ResourceID     string          `json:"resource_id,omitempty"`
	ResourceName   string          `json:"resource_name,omitempty"`
	Changes        *Changes        `json:"changes,omitempty"`
	Result         Result          `json:"result"`
	Severity       Severity        `json:"severity"`
	Message        string          `json:"message,omitempty"`
	Metadata       map[string]any  `json:"metadata,omitempty"`
	RequestID      string          `json:"request_id,omitempty"`
	SessionID      string          `json:"session_id,omitempty"`
	At             time.Time       `json:"at"`
	Label          *vialabel.Label `json:"label,omitempty"`
}

// WithID gives the entry the identity it is stored under. The same identity
// is stored once.
func (a *AuditLog) WithID(id shared.ID) *AuditLog {
	a.id = id
	return a
}

// Fit makes every value storable: characters PostgreSQL has no room for (NUL)
// are replaced and values are cut to their columns.
func (a *AuditLog) Fit() error {
	for _, v := range []struct {
		s   *string
		max int
	}{
		{&a.actorEmail, maxEntryEmail}, {&a.actorIP, maxEntryIP}, {&a.actorUserAgent, 0},
		{&a.resourceID, maxEntryResource}, {&a.resourceName, maxEntryName}, {&a.message, 0},
		{&a.requestID, maxEntryRequest}, {&a.sessionID, maxEntryRequest},
	} {
		*v.s = fitText(*v.s, v.max)
	}
	meta, err := fitMap(a.metadata)
	if err != nil {
		return fmt.Errorf("audit entry metadata: %w", err)
	}
	if meta == nil {
		meta = map[string]any{}
	}
	a.metadata = meta
	if a.changes != nil {
		c := &Changes{}
		if c.Before, err = fitMap(a.changes.Before); err != nil {
			return fmt.Errorf("audit entry changes: %w", err)
		}
		if c.After, err = fitMap(a.changes.After); err != nil {
			return fmt.Errorf("audit entry changes: %w", err)
		}
		a.changes = c
	}
	return nil
}

func fitText(s string, limit int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
	if limit > 0 {
		if r := []rune(s); len(r) > limit {
			return string(r[:limit])
		}
	}
	return s
}

// fitMap is m as it is stored (JSON), without NUL characters.
func fitMap(m map[string]any) (map[string]any, error) {
	if m == nil {
		return nil, nil //nolint:nilnil // nothing stays nothing
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var out map[string]any
	if err := d.Decode(&out); err != nil {
		return nil, err
	}
	if bytes.Contains(raw, []byte(`\u0000`)) {
		out, _ = withoutNUL(out).(map[string]any)
	}
	return out, nil
}

func withoutNUL(v any) any {
	switch t := v.(type) {
	case string:
		return fitText(t, 0)
	case []any:
		for i := range t {
			t[i] = withoutNUL(t[i])
		}
		return t
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[fitText(k, 0)] = withoutNUL(e)
		}
		return out
	}
	return v
}

// EncodeEntry is the entry as a durable job keeps it, with the label of the
// agent that acted (docs/architecture/via-label.md). It makes a storable.
func EncodeEntry(a *AuditLog, label *vialabel.Label) (string, error) {
	if err := a.Fit(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(queuedEntry{
		ID: a.id, ActorID: a.actorID, ActorEmail: a.actorEmail, ActorIP: a.actorIP, ActorUserAgent: a.actorUserAgent,
		Action: a.action, ResourceType: a.resourceType, ResourceID: a.resourceID, ResourceName: a.resourceName,
		Changes: a.changes, Result: a.result, Severity: a.severity, Message: a.message, Metadata: a.metadata,
		RequestID: a.requestID, SessionID: a.sessionID, At: a.timestamp, Label: label,
	})
	if err != nil {
		return "", fmt.Errorf("encode audit entry: %w", err)
	}
	return string(raw), nil
}

// DecodeEntry reads an entry a durable job of tenantID kept. Actions are not
// checked: an entry of a newer version is written as it is.
func DecodeEntry(payload string, tenantID shared.ID) (*AuditLog, *vialabel.Label, error) {
	d := json.NewDecoder(strings.NewReader(payload))
	d.UseNumber()
	var q queuedEntry
	if err := d.Decode(&q); err != nil {
		return nil, nil, fmt.Errorf("read queued audit entry: %w", err)
	}
	if q.Label != nil && q.Label.TenantID != tenantID {
		q.Label = nil
	}
	return Reconstitute(q.ID, &tenantID, q.ActorID, q.ActorEmail, q.ActorIP, q.ActorUserAgent, q.Action, q.ResourceType,
		q.ResourceID, q.ResourceName, q.Changes, q.Result, q.Severity, q.Message, q.Metadata, q.RequestID, q.SessionID, q.At), q.Label, nil
}

// ShortEntry replaces an entry whose content the store refuses: what
// happened, to what, with which result and when. a is nil when the kept entry
// cannot be read at all.
func ShortEntry(a *AuditLog, id, tenantID shared.ID, at time.Time, label *vialabel.Label) *AuditLog {
	s := &AuditLog{id: id, tenantID: &tenantID, action: ActionIngestFailed, resourceType: ResourceTypeIngest,
		result: ResultFailure, severity: SeverityMedium, timestamp: at,
		message:  "The details of this entry could not be stored",
		metadata: map[string]any{"shortened": true}}
	if label != nil {
		// Who acted stays named when the label itself cannot be stored again.
		s.metadata["agent_kind"], s.metadata["agent_name"] = string(label.Kind), fitText(label.Name, maxEntryEmail)
	}
	if a == nil {
		return s
	}
	s.action, s.resourceType = Action(fitText(string(a.action), maxEntryAction)), ResourceType(fitText(string(a.resourceType), maxEntryType))
	s.resourceID, s.timestamp = fitText(a.resourceID, maxEntryResource), a.timestamp
	s.actorID, s.actorEmail = a.actorID, fitText(a.actorEmail, maxEntryEmail)
	if a.result.IsValid() {
		s.result = a.result
	}
	if a.severity.IsValid() {
		s.severity = a.severity
	}
	return s
}
