package handler

// Read tools the assistant has besides the MCP registry: scans, sensors, the
// scope summary and the vulnerability catalog. Each sends one GET through the
// API's own router with the person's credentials (as a page view does,
// view_parts.go), so it passes exactly its endpoint's gates and returns what
// the endpoint returns that person, masking included. Only a fixed list of
// fields goes on to the model. The path is the server's; arguments only fill
// checked query parameters.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// personRead sends one GET as the person of a request.
type personRead func(ctx context.Context, target string) (json.RawMessage, error)

// personReader returns the read of r's person through the API's router.
func personReader(router func() http.Handler, r *http.Request) personRead {
	parts := newViewParts(router, nil, viewOptions{name: "assistant", passErrors: true})
	return func(ctx context.Context, target string) (json.RawMessage, error) {
		// A dispatched part does not count against the person's read budget
		// by itself; each of these is a read of theirs.
		if !middleware.ChargeReadCost(ctx, 1) {
			return nil, errReadBudget
		}
		p := parts.dispatch(router(), r.WithContext(ctx), target)
		switch {
		case p.Status == http.StatusOK && len(p.Body) > 0:
			return p.Body, nil
		case p.Status == http.StatusNotFound:
			return nil, shared.ErrNotFound
		case p.Status == http.StatusUnauthorized, p.Status == http.StatusForbidden:
			return nil, fmt.Errorf("%w: you do not have access to this", shared.ErrForbidden)
		case p.Status == http.StatusBadRequest:
			return nil, toolInputError{"invalid arguments"}
		}
		return nil, fmt.Errorf("assistant read: status %d", p.Status)
	}
}

// Arguments and fields of the list tools.
const (
	argStatus = "status"
	argHealth = "health"
	argSearch = "search"
	argState  = "state"
	argSort   = "sort"
)

var errReadBudget = errors.New("assistant read: the read limit is used up")

const assistantPaging = `"page":{"type":"integer","description":"page number, from 1"},` +
	`"limit":{"type":"integer","description":"rows per page (default 25, max 100)"}`

// assistantRESTTools are the session's extra read tools over read.
func assistantRESTTools(read personRead) []mcpTool {
	return []mcpTool{
		{
			Name: "list_scans",
			Description: "The organization's scans you can see: name, status, schedule, last run and its result, next run, " +
				"run counts. Filters: status, last_run_status, search." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"status":{"type":"string","enum":["active","paused","disabled"]},` +
				`"search":{"type":"string","description":"text in the name or description"},` + assistantPaging + `}}`),
			RequiredPerm: string(permission.ScansRead),
			call: restListTool(read, "/api/v1/scans", "scans", map[string]string{argStatus: argStatus, argSearch: "q"},
				"id", assetNameField, "description", argStatus, "scan_type", "scanner_name", "intensity", "depth", "schedule_type",
				"schedule_timezone", "next_run_at", "last_run_at", "last_run_status", "last_missed_at", "last_missed_reason",
				"total_runs", "successful_runs", "failed_runs", "partial_runs", "approval_status"),
		},
		{
			Name: "list_sensors",
			Description: "The organization's sensors as the Sensors page shows them: name, display_state " +
				"(working, needs_attention, offline, paused, connecting, removed), top_reason, the problems with " +
				"their fix (health_reasons), the zones each one scans and the networks of those zones, version, " +
				"capabilities, last contact and load. Filters: health, status, search." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"health":{"type":"string","enum":["unknown","online","late","stale","offline","error"]},` +
				`"status":{"type":"string","enum":["active","disabled","revoked"]},` +
				`"search":{"type":"string"},` + assistantPaging + `}}`),
			RequiredPerm: string(permission.SensorsRead),
			call:         listSensorsTool(read),
		},
		{
			Name: "scope_summary",
			Description: "Counts of the organization's testing scope: entries and exclusions, and how much of the " +
				"internet-facing inventory they cover. Use check_scope for one target.",
			InputSchema:  json.RawMessage(`{"type":"object","properties":{}}`),
			RequiredPerm: string(permission.ScopeRead),
			Module:       moduledom.ModuleScopeConfig,
			call: func(ctx context.Context, _ string, _ json.RawMessage) (any, error) {
				return readFields(ctx, read, "/api/v1/scope/stats", "total_targets", "active_targets", "total_exclusions",
					"active_exclusions", "coverage", "inventory_internet_facing", "inventory_in_scope", "inventory_excluded",
					"inventory_not_covered", "inventory_internal")
			},
		},
	}
}

// restListTool is a tool over one list endpoint. params maps an argument to
// the endpoint's query parameter; fields are the row fields passed on.
func restListTool(read personRead, path, key string, params map[string]string, fields ...string) func(context.Context, string, json.RawMessage) (any, error) {
	return restListToolWith(read, path, key, params, nil, fields...)
}

// rowAdder adds to the listed rows what another endpoint knows about them.
type rowAdder func(ctx context.Context, rows []map[string]json.RawMessage) error

func restListToolWith(read personRead, path, key string, params map[string]string, add rowAdder, fields ...string) func(context.Context, string, json.RawMessage) (any, error) {
	return func(ctx context.Context, _ string, raw json.RawMessage) (any, error) {
		var a map[string]any
		if err := parseToolArgs(raw, &a); err != nil {
			return nil, err
		}
		page, limit := pageOf(intArg(a[mcpParamPage]), intArg(a[neighborhoodLimitParam]))
		q := url.Values{mcpParamPage: {strconv.Itoa(page)}, mcpParamPerPage: {strconv.Itoa(limit)}}
		for arg, param := range params {
			if v, ok := a[arg].(string); ok && strings.TrimSpace(v) != "" {
				q.Set(param, strings.TrimSpace(v))
			}
		}
		body, err := read(ctx, path+"?"+q.Encode())
		if err != nil {
			return nil, err
		}
		var res struct {
			Data  []map[string]json.RawMessage `json:"data"`
			Items []map[string]json.RawMessage `json:"items"`
			Total int64                        `json:"total"`
		}
		if err := json.Unmarshal(body, &res); err != nil {
			return nil, fmt.Errorf("assistant read %s: %w", path, err)
		}
		rows := make([]map[string]json.RawMessage, 0, len(res.Data)+len(res.Items))
		for _, r := range append(res.Data, res.Items...) {
			rows = append(rows, pick(r, fields))
		}
		if add != nil {
			if err := add(ctx, rows); err != nil {
				return nil, err
			}
		}
		return untrustedResult(map[string]any{key: rows}, pageMeta(pagination.Pagination{Page: page, PerPage: limit}, res.Total)), nil
	}
}

// listSensorsTool is list_sensors: the sensor list with the words the page
// uses, and each sensor's zones.
func listSensorsTool(read personRead) func(context.Context, string, json.RawMessage) (any, error) {
	return restListToolWith(read, "/api/v1/sensors", "sensors",
		map[string]string{argHealth: argHealth, argStatus: argStatus, argSearch: argSearch}, addSensorZones(read),
		"id", assetNameField, "type", "description", argStatus, argHealth, argState, "display_state", "top_reason",
		"health_reasons", "status_message", "version", "capabilities", "region",
		"current_jobs", "available_slots", "last_seen_at", "heartbeat_state", "error_count")
}

// addSensorZones adds each sensor's zones with their networks: one read for
// the whole page of rows. A person who may not see scan zones gets the
// sensors without them.
func addSensorZones(read personRead) rowAdder {
	return func(ctx context.Context, rows []map[string]json.RawMessage) error {
		if len(rows) == 0 {
			return nil
		}
		body, err := read(ctx, "/api/v1/scan-zones")
		//errmap:ok no answer is mapped: who may not see zones gets the sensors without them
		if errors.Is(err, shared.ErrForbidden) || errors.Is(err, shared.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		type zone struct {
			Name   string   `json:"name"`
			Ranges []string `json:"ranges"`
		}
		var res struct {
			Data []struct {
				zone
				SensorIDs []string `json:"sensor_ids"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &res); err != nil {
			return fmt.Errorf("assistant read scan zones: %w", err)
		}
		bySensor := map[string][]zone{}
		for _, z := range res.Data {
			for _, id := range z.SensorIDs {
				bySensor[id] = append(bySensor[id], z.zone)
			}
		}
		for _, row := range rows {
			var id string
			if json.Unmarshal(row["id"], &id) != nil || len(bySensor[id]) == 0 {
				continue
			}
			zones, err := json.Marshal(bySensor[id])
			if err != nil {
				return err
			}
			row["zones"] = zones
		}
		return nil
	}
}

func intArg(v any) int {
	if f, ok := v.(float64); ok && f > 0 && f < 1e6 {
		return int(f)
	}
	return 0
}

// emptyJSON reports null or an empty string: nothing to tell the model.
func emptyJSON(v json.RawMessage) bool {
	var s *string
	return json.Unmarshal(v, &s) == nil && (s == nil || *s == "")
}

func pick(row map[string]json.RawMessage, fields []string) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(fields))
	for _, f := range fields {
		if v, ok := row[f]; ok && !emptyJSON(v) {
			out[f] = v
		}
	}
	return out
}

func readFields(ctx context.Context, read personRead, target string, fields ...string) (map[string]json.RawMessage, error) {
	body, err := read(ctx, target)
	if err != nil {
		return nil, err
	}
	var row map[string]json.RawMessage
	if err := json.Unmarshal(body, &row); err != nil {
		return nil, fmt.Errorf("assistant read: %w", err)
	}
	return pick(row, fields), nil
}
