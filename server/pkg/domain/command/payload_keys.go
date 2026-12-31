package command

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// PayloadTool is the tool a command payload asks for: "scanner", else
// "preferred_tool" (the keys the zone claim predicate and ingest read), or
// "".
func PayloadTool(payload json.RawMessage) string {
	if len(payload) == 0 {
		return ""
	}
	var p struct {
		Scanner       string `json:"scanner"`
		PreferredTool string `json:"preferred_tool"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return ""
	}
	if p.Scanner != "" {
		return p.Scanner
	}
	return p.PreferredTool
}

// PayloadKeyDiscoveryMaxRequests is the scanner config key of a path
// discovery job's per-origin request budget (the webguess mapping of the
// contract's max_requests_per_origin).
const PayloadKeyDiscoveryMaxRequests = "max_requests"

// MaxDiscoveryRequests bounds what a payload may ask for as a path discovery
// request budget; the platform's per-origin budget bounds it further when the
// job is dispatched (the web job guard).
const MaxDiscoveryRequests = 100_000

// PayloadScanRunID is the scan run a command payload belongs to (the
// "scan_run_id" key a workflow step carries, else the "run_id" of a single
// scan), or "" when it names none.
func PayloadScanRunID(payload json.RawMessage) string {
	var p struct {
		ScanRunID string `json:"scan_run_id"`
		RunID     string `json:"run_id"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return ""
	}
	if id := strings.TrimSpace(p.ScanRunID); id != "" {
		return id
	}
	return strings.TrimSpace(p.RunID)
}

// PayloadDiscoveryMaxRequests is a path discovery job's per-origin request
// budget from its "config" or "scanner_config" (0 when it names none; at
// most MaxDiscoveryRequests).
func PayloadDiscoveryMaxRequests(payload json.RawMessage) int {
	var p struct {
		Config        map[string]any `json:"config"`
		ScannerConfig map[string]any `json:"scanner_config"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return 0
	}
	for _, cfg := range []map[string]any{p.ScannerConfig, p.Config} {
		switch v := cfg[PayloadKeyDiscoveryMaxRequests].(type) {
		case float64:
			if v > 0 {
				return int(min(v, MaxDiscoveryRequests))
			}
		case int:
			if v > 0 {
				return min(v, MaxDiscoveryRequests)
			}
		}
	}
	return 0
}

// PayloadCapability is the capability a scan payload names ("capability",
// e.g. "enumerate.web_paths@1"), trimmed; "" when it names none.
func PayloadCapability(payload json.RawMessage) string {
	if len(payload) == 0 || !bytes.Contains(payload, []byte(`"capability"`)) {
		return ""
	}
	var p struct {
		Capability string `json:"capability"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return ""
	}
	return strings.TrimSpace(p.Capability)
}

// PayloadKeyStepCapability names the capability a job serves when its tool
// runs it as another one (a takeover check is a template scan to the
// sensor). For the platform only: a sensor does not read it.
const PayloadKeyStepCapability = "step_capability"

// PayloadStepCapability is the capability PayloadKeyStepCapability names; ""
// when the job is what its tool runs.
func PayloadStepCapability(payload json.RawMessage) string {
	if len(payload) == 0 || !bytes.Contains(payload, []byte(`"`+PayloadKeyStepCapability+`"`)) {
		return ""
	}
	var p struct {
		StepCapability string `json:"step_capability"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return ""
	}
	return strings.TrimSpace(p.StepCapability)
}

// PayloadTargets are the targets a command payload names ("targets" and
// "target", the keys sensors read), trimmed and de-duplicated, in order.
func PayloadTargets(payload json.RawMessage) []string {
	if len(payload) == 0 {
		return nil
	}
	var p struct {
		Targets []any `json:"targets"`
		Target  any   `json:"target"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(v any) {
		s, ok := v.(string)
		if !ok {
			return
		}
		if s = strings.TrimSpace(s); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, t := range p.Targets {
		add(t)
	}
	add(p.Target)
	return out
}

// ErrTargetsUnreadable: a payload has a field that names targets, in a form
// no reader knows.
var ErrTargetsUnreadable = errors.New("the targets of the command cannot be read")

// PayloadTargetNames are the targets a command payload names (ReadTargetNames);
// nil when they cannot be read.
func PayloadTargetNames(payload json.RawMessage) []string {
	names, err := ReadTargetNames(payload)
	if err != nil {
		return nil
	}
	return names
}

// ReadTargetNames are the targets a command payload names: "targets" and
// "target", the keys sensors read, at the top level and in "context" (the run
// context a step carries, which narrowPayload narrows too), and the address of
// a validate command's target; trimmed and de-duplicated. A field that is
// absent, null or empty names none. One that is present in another form is
// ErrTargetsUnreadable: a job whose targets nobody can check is not sent.
func ReadTargetNames(payload json.RawMessage) ([]string, error) {
	if len(payload) == 0 {
		return nil, nil
	}
	type targetFields struct {
		Targets json.RawMessage `json:"targets"`
		Target  json.RawMessage `json:"target"`
	}
	var p struct {
		targetFields
		Context *targetFields `json:"context"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return nil, ErrTargetsUnreadable
	}
	seen := map[string]bool{}
	var out []string
	add := func(raw json.RawMessage) error {
		var name *string
		if json.Unmarshal(raw, &name) != nil {
			// A validate command names its probe target as an object.
			var obj struct {
				Address *string `json:"address"`
			}
			if json.Unmarshal(raw, &obj) != nil || obj.Address == nil {
				return ErrTargetsUnreadable
			}
			name = obj.Address
		}
		if name == nil {
			return nil
		}
		if n := strings.TrimSpace(*name); n != "" && !seen[strings.ToLower(n)] {
			seen[strings.ToLower(n)] = true
			out = append(out, n)
		}
		return nil
	}
	fields := []targetFields{p.targetFields}
	if p.Context != nil {
		fields = append(fields, *p.Context)
	}
	for _, f := range fields {
		var list []json.RawMessage
		if len(f.Targets) > 0 && json.Unmarshal(f.Targets, &list) != nil {
			return nil, ErrTargetsUnreadable
		}
		if len(f.Target) > 0 {
			list = append(list, f.Target)
		}
		for _, raw := range list {
			if err := add(raw); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// NamesTargets reports whether a command of the type sends traffic to the
// targets its payload names.
func NamesTargets(t CommandType) bool {
	switch t {
	case CommandTypeScan, CommandTypeValidate, CommandTypeRetest, CommandTypeConnectorScan:
		return true
	}
	return false
}

// ErrTemplateContent: a custom template of a payload does not decode.
var ErrTemplateContent = errors.New("a custom template content is not valid base64")

// PayloadTemplateDigests are the digests of the custom templates a command
// payload carries ("custom_templates"[].content, base64-decoded after
// trimming, as sensors decode it): "sha256:" + lower-case hex, in payload
// order, duplicates kept. nil when it carries none. The job statement
// lists them (jobsign.Statement.Templates).
func PayloadTemplateDigests(payload json.RawMessage) ([]string, error) {
	if len(payload) == 0 || !bytes.Contains(payload, []byte(`"custom_templates"`)) {
		return nil, nil
	}
	var p struct {
		CustomTemplates []struct {
			Content string `json:"content"`
		} `json:"custom_templates"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTemplateContent, err)
	}
	if len(p.CustomTemplates) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(p.CustomTemplates))
	for i, t := range p.CustomTemplates {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(t.Content))
		if err != nil {
			return nil, fmt.Errorf("%w (template %d)", ErrTemplateContent, i)
		}
		sum := sha256.Sum256(raw)
		out = append(out, "sha256:"+hex.EncodeToString(sum[:]))
	}
	return out, nil
}

// PayloadPortSettings are a scan command's port settings: "ports" (a list,
// "full" or "top-N") and "top_ports" (100, 1000), from its "config" or
// "scanner_config"; "" when absent. Ingest reads them as the coverage of a
// port scan.
func PayloadPortSettings(payload json.RawMessage) (ports, topPorts string) {
	if len(payload) == 0 {
		return "", ""
	}
	var p struct {
		Config        map[string]any `json:"config"`
		ScannerConfig map[string]any `json:"scanner_config"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return "", ""
	}
	str := func(v any) string {
		switch x := v.(type) {
		case string:
			return strings.TrimSpace(x)
		case float64:
			return fmt.Sprintf("%d", int64(x))
		}
		return ""
	}
	for _, cfg := range []map[string]any{p.Config, p.ScannerConfig} {
		if ports == "" {
			ports = str(cfg["ports"])
		}
		if topPorts == "" {
			topPorts = str(cfg["top_ports"])
		}
	}
	return ports, topPorts
}
