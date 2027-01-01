package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// The arguments of a tool or prompt call. Every tool reads them through
// strictArgs, so what the caller wrote, what the tool runs with and what the
// audit entry says are the same thing, and through callTool, so a call always
// ends with an answer and an audit entry.

const (
	argCampaignID   = "campaign_id"
	jsonNull        = "null"
	mcpInternalText = "the server could not complete this call; try again later"
)

// callTool runs one tool with the arguments the caller sent: read exactly
// (strictArgs), then execTool. A panic in a tool is an internal error, so the
// caller still records and answers the call.
func (h *MCPHandler) callTool(ctx context.Context, tenantID string, tool *mcpTool, raw json.RawMessage) (text []byte, terr *mcpError) {
	_, args, err := strictArgs(tool, raw)
	if err != nil {
		//errmap:ok a sentence of strictArgs that names the argument to correct
		return nil, &mcpError{Code: mcpErrInvalidArgument, Message: err.Error()}
	}
	defer interrupted(tool, args, &terr)
	defer h.recoverCall(tool.Name, &terr)
	return h.execTool(ctx, tenantID, tool, args)
}

// recoverCall turns a panic of the tool or prompt name into an internal
// error. Use it with defer.
func (h *MCPHandler) recoverCall(name string, terr **mcpError) {
	if r := recover(); r != nil {
		h.logger.Error("mcp call panicked", "name", name, "panic", logger.SanitizeError(fmt.Errorf("%v", r)), "stack", string(debug.Stack()))
		*terr = &mcpError{Code: mcpErrInternal, Message: mcpInternalText, Retryable: true}
	}
}

// interrupted turns a failure that says nothing about the outcome into
// "unknown" for a tool that changes something: it had started. Use it with
// defer, registered before recoverCall so that it sees a panic's error.
func interrupted(tool *mcpTool, args json.RawMessage, terr **mcpError) {
	if e := *terr; e != nil && !e.ran && tool.changes() && (e.Code == mcpErrInternal || e.Code == mcpErrUnavailable || e.Code == mcpErrResultTooLarge) {
		u := writeInterrupted(args)
		*terr = &u
	}
}

// toolArguments are the names a tool takes, sorted.
func toolArguments(schema json.RawMessage) ([]string, error) {
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(schema, &s); err != nil {
		return nil, errors.New("invalid arguments: the tool has no readable input schema")
	}
	names := make([]string, 0, len(s.Properties))
	for k := range s.Properties {
		names = append(names, k)
	}
	slices.Sort(names)
	return names, nil
}

// oldIDArgument is the argument that a read tool also takes under its old
// name "id", or "".
func oldIDArgument(tool *mcpTool, names []string) string {
	if tool.Write || tool.Propose || slices.Contains(names, "id") {
		return ""
	}
	for _, n := range []string{argCampaignID, aiCheckFindingID} {
		if slices.Contains(names, n) {
			return n
		}
	}
	return ""
}

// strictArgs decodes a tool's arguments: a JSON object whose keys are exactly
// the property names of the tool's input schema (case-sensitive), each at
// most once. It returns the decoded map (for a write tool's digest) and its
// canonical encoding (for the summary, the executor and the audit entry).
// Anything else is refused, never folded or dropped: a filter that is
// silently left out answers more than was asked.
func strictArgs(tool *mcpTool, raw json.RawMessage) (map[string]any, json.RawMessage, error) {
	names, err := toolArguments(tool.InputSchema)
	if err != nil {
		return nil, nil, err
	}
	args := map[string]any{}
	if b := bytes.TrimSpace(raw); len(b) == 0 || string(b) == jsonNull {
		return args, json.RawMessage("{}"), nil
	}
	oldID := oldIDArgument(tool, names)
	malformed := errors.New("invalid arguments: malformed JSON")
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, nil, errors.New("invalid arguments: expected a JSON object")
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, nil, malformed
		}
		key, ok := tok.(string)
		if !ok {
			return nil, nil, malformed
		}
		if key == "id" && oldID != "" {
			key = oldID
		}
		if !slices.Contains(names, key) && !slices.Contains(tool.oldArgs, key) {
			return nil, nil, unknownArgument(key, names)
		}
		if _, dup := args[key]; dup {
			return nil, nil, fmt.Errorf("invalid arguments: argument %q given more than once", key)
		}
		var v any
		if err := dec.Decode(&v); err != nil {
			return nil, nil, malformed
		}
		args[key] = v
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, nil, malformed
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, nil, malformed
	}
	if tool.normalize != nil {
		if err := tool.normalize(args); err != nil {
			return nil, nil, err
		}
	}
	canonical, err := json.Marshal(args)
	if err != nil {
		return nil, nil, malformed
	}
	return args, canonical, nil
}

// unknownArgument names the argument the caller invented and the ones it may
// use, so an AI client corrects itself.
func unknownArgument(key string, names []string) error {
	allowed := "it takes no arguments"
	if len(names) > 0 {
		allowed = "it takes: " + strings.Join(names, ", ")
	}
	return fmt.Errorf("invalid arguments: unknown argument %q; %s (argument names are case-sensitive)",
		safetext.SingleLine(guardString(key, 64), 64), allowed)
}

// checkArgs refuses an argument the prompt does not take.
func (p *mcpPrompt) checkArgs(args map[string]string) error {
	names := p.argumentNames()
	for k := range args {
		if !slices.Contains(names, k) {
			return toolInputError{unknownArgument(k, names).Error()}
		}
	}
	return nil
}

func (p *mcpPrompt) argumentNames() []string {
	names := make([]string, 0, len(p.Arguments))
	for _, a := range p.Arguments {
		names = append(names, a.Name)
	}
	return names
}

// --- the audit entry ---------------------------------------------------------

// mcpAuditSafeArgs is the allowlist of tool-argument keys whose value is
// recorded in the audit trail when it looks like an id or an enum value. Any
// other argument (e.g. free-text `search`) is recorded present but redacted,
// so the trail never stores query content or finding data.
//
//nolint:goconst // argument names, as the input schemas spell them
var mcpAuditSafeArgs = map[string]bool{
	"id": true, "severity": true, "status": true, "source": true,
	"exposure": true, "criticality": true, "kev_only": true,
	"min_epss": true, "limit": true,
	// pentest report-writing tools/prompts: ids + enum-like filters only.
	"campaign_id": true, "finding_id": true, "section": true, "category": true,
	// write tools: the confirmation the call presents.
	"confirmation_id": true,
	// check_scope: the intensity and program are enum/ids; the target is hashed.
	"intensity": true, "program_id": true,
}

// mcpAuditIDLists are lists of ids recorded with their number and the first
// ones (mcpAuditMaxList).
var mcpAuditIDLists = map[string]bool{"finding_ids": true}

// mcpAuditHashedArgs are keys recorded as a digest of their value.
var mcpAuditHashedArgs = map[string]bool{"target": true}

const (
	mcpAuditRedacted = "<redacted>"
	// mcpAuditMaxList caps the values of one argument in the entry.
	mcpAuditMaxList = 20
)

// mcpAuditValue is an id or an enum value (or a comma list of them): one word.
var mcpAuditValue = regexp.MustCompile(`^[A-Za-z0-9_.:,+-]{0,64}$`)

// sanitizeMCPArgs reduces the arguments of a call to an audit-safe summary of
// bounded size: the tool's own argument names, a value only for an
// allowlisted argument whose value is a word, a number or a yes/no, and how
// many names the tool does not have.
func sanitizeMCPArgs(names []string, raw json.RawMessage) map[string]any {
	if b := bytes.TrimSpace(raw); len(b) == 0 || string(b) == jsonNull {
		return nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return map[string]any{"_unparsable": true}
	}
	out := make(map[string]any, len(names))
	unknown := 0
	for k, v := range m {
		if k != "id" && !slices.Contains(names, k) {
			unknown++
			continue
		}
		out[k] = auditArgument(k, v)
	}
	if unknown > 0 {
		out["_unknown_arguments"] = unknown
	}
	return out
}

func auditArgument(key string, raw json.RawMessage) any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return mcpAuditRedacted
	}
	if s, ok := v.(string); ok && mcpAuditHashedArgs[key] {
		return hashAuditTarget(s)
	}
	if list, ok := v.([]any); ok && (key == argChanges || key == argComments) {
		// the findings named, never the reasons or the text
		ids := make([]any, 0, len(list))
		for _, c := range list {
			m, _ := c.(map[string]any)
			ids = append(ids, m[argFindingID])
		}
		v, key = ids, argFindingIDs
	}
	if ids, ok := v.([]any); ok && mcpAuditIDLists[key] {
		first := make([]any, 0, mcpAuditMaxList)
		for _, id := range ids[:min(len(ids), mcpAuditMaxList)] {
			first = append(first, auditScalar(id))
		}
		return map[string]any{fixParamCount: len(ids), "first": first}
	}
	if !mcpAuditSafeArgs[key] {
		return mcpAuditRedacted
	}
	list, ok := v.([]any)
	if !ok {
		return auditScalar(v)
	}
	if len(list) > mcpAuditMaxList {
		return mcpAuditRedacted
	}
	out := make([]any, len(list))
	for i := range list {
		out[i] = auditScalar(list[i])
	}
	return out
}

func auditScalar(v any) any {
	switch t := v.(type) {
	case nil, bool:
		return t
	case string:
		if mcpAuditValue.MatchString(t) {
			return t
		}
	case json.Number:
		if mcpAuditValue.MatchString(t.String()) {
			return t
		}
	}
	return mcpAuditRedacted
}

// mcpUnknownName is the name of the audit entry of a call that names no tool
// or prompt: a name the caller invents is never a resource of its own.
const mcpUnknownName = "unknown"

// auditRequestedName is the metadata key of the name the caller asked for.
const auditRequestedName = "requested_name"

// auditName is a name the caller sent as the entry may show it.
func auditName(name string) string {
	if !mcpAuditValue.MatchString(name) {
		return mcpAuditRedacted
	}
	return name
}

// addAuditMetadata adds keys and values given in pairs.
func addAuditMetadata(metadata map[string]any, pairs []string) {
	for i := 0; i+1 < len(pairs); i += 2 {
		metadata[pairs[i]] = pairs[i+1]
	}
}

// mcpUnknownNamePerMinute and the burst bound those entries for one
// connection, so inventing names cannot fill the audit trail. The calls past
// it are still refused and only written to the server's debug log.
const (
	mcpUnknownNamePerMinute = 2
	mcpUnknownNameBurst     = 10
)

// auditUnknownName reports whether the call of a name that does not exist gets
// an audit entry, and the name as the entry may show it.
func (h *MCPHandler) auditUnknownName(ctx context.Context, tenantID, kind, name string) (string, bool) {
	name = auditName(name)
	if ok, _ := h.unknownNames.allow(kind+"/"+scopeLimitKey(ctx, tenantID), time.Now()); !ok {
		h.logger.Debug("mcp call of a name that does not exist, not audited again", "kind", kind, "name", name)
		return "", false
	}
	return name, true
}
