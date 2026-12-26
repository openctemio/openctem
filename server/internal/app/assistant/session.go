package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
)

// ErrSessionEnded is a session that no longer passes the checks its own
// requests pass: signed out, membership suspended, organization closed.
var ErrSessionEnded = errors.New("assistant: the session has ended")

// Session is everything an answer may do, bound to the signed-in person's own
// request. The service has no other way to read data: it holds no repository
// of findings or assets, no service account and no cache of results.
type Session interface {
	// Refresh runs the checks the person's own request runs now (session
	// revocation, membership, organization access, permissions) and returns
	// a context carrying their current rights. ErrSessionEnded when they no
	// longer pass.
	Refresh(ctx context.Context) (context.Context, error)
	// Tools are the read tools the person may run now.
	Tools(ctx context.Context) []Tool
	// Closed are the areas the person has no permission to read now. They come
	// from the permissions alone, never from what the organization has.
	Closed(ctx context.Context) []Area
	// Call runs one read tool as the person.
	Call(ctx context.Context, name string, args json.RawMessage) ToolResult
	// Records returns the records of refs the person may open now, by ref.
	// A ref that is missing or not readable is absent from the map. An error
	// means the check could not be made.
	Records(ctx context.Context, refs []Ref) (map[Ref]Record, error)
}

// Tool is one read tool as the model sees it.
type Tool struct {
	Name        string
	Description string
	InputSchema json.RawMessage
	// Class is the most sensitive data class the tool returns once fields
	// above the ceiling are dropped. A tool above the organization's ceiling
	// is not offered and not run.
	Class aipolicy.Class
}

// Area is what a read permission opens.
type Area struct {
	// Name is how the model calls it; Needs is the permission; Tools are the
	// tools it would open.
	Name  string
	Needs string
	Tools []string
}

// ToolResult is one call's outcome: guarded JSON, or a typed refusal.
type ToolResult struct {
	Text string
	// List is the console list that shows exactly the rows counted ("" = none).
	List         string
	ErrorCode    string
	ErrorMessage string
}

// Failed reports a refused or failed call.
func (r ToolResult) Failed() bool { return r.ErrorCode != "" }

// Ref names a record an answer can link to.
type Ref struct {
	Type string
	ID   string
}

// Record types an answer can cite.
const (
	RefFinding       = "finding"
	RefAsset         = "asset"
	RefCampaign      = "campaign"
	RefVulnerability = "vulnerability"
	RefScan          = "scan"
	RefSensor        = "sensor"
	RefHelp          = "help"
)

// Record is a readable record: its current name and where it opens. Href is
// built by the server from the type and id, never from model output.
type Record struct {
	Label string
	Href  string
	// Severity and Asset are a finding's own, as the record has them now.
	Severity string
	Asset    string
	// Due is when the finding must be fixed (zero: no deadline).
	Due time.Time
}
