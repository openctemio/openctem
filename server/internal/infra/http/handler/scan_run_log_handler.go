package handler

// The scan run log (docs/architecture/scan-run-log.md):
//
//	GET /api/v1/scan-runs/{id}/log  what each task of a run sent to each host
//	GET /api/v1/scan-runs/lookup        "was this us?": the tasks that sent
//	                                    requests to a host or an address, or whose
//	                                    traffic left from an address, in a window
//
// Both follow the run reads: scans:read and the scans module; the run read
// checks the run is visible (another organization's run is not found); the
// lookup leaves out tasks about a finding for a caller who may not list
// runs about findings. Every value a sensor reported is shown as text.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/runlog"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/safego"
	"github.com/openctemio/openctem/server/pkg/apierror"
	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	runlogdom "github.com/openctemio/openctem/server/pkg/domain/runlog"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// runLogReader reads run logs (*runlog.Service).
type runLogReader interface {
	ListForRun(ctx context.Context, tenantID, runID shared.ID, limit, offset int) (runlog.RunLog, error)
	Lookup(ctx context.Context, tenantID shared.ID, in runlog.LookupInput) (runlog.LookupResult, error)
}

// SetRunLog serves the run log reads from r.
func (h *ScanWorkflowHandler) SetRunLog(r runLogReader) { h.runLog = r }

// RunLogStatus counts a host's responses by class.
type RunLogStatus struct {
	S2xx  int64 `json:"2xx"`
	S3xx  int64 `json:"3xx"`
	S4xx  int64 `json:"4xx"`
	S5xx  int64 `json:"5xx"`
	Error int64 `json:"error"`
}

// RunLogTask is one task of a run log: the tool, how its traffic left and
// which checks it ran.
type RunLogTask struct {
	TaskID      string  `json:"task_id"`
	RunID       *string `json:"run_id,omitempty"`
	StepKey     string  `json:"step_key,omitempty"`
	SensorID    *string `json:"sensor_id,omitempty"`
	SensorName  string  `json:"sensor_name,omitempty"`
	Tool        string  `json:"tool"`
	ToolVersion string  `json:"tool_version,omitempty"`
	// Via is how the traffic left: direct, proxy, shared (a platform
	// sensor; its published egress applies) or unknown.
	Via string `json:"via" enums:"direct,proxy,shared,unknown"`
	// SeenAddress is the address the platform saw the sensor at when it
	// completed the task (direct traffic only).
	SeenAddress string `json:"seen_address,omitempty"`
	// ExitAddresses are the verified exit addresses of the proxy endpoints
	// the traffic went through.
	ExitAddresses []string `json:"exit_addresses"`
	Checks        []string `json:"checks"`
	ChecksTotal   int      `json:"checks_total"`
	// ChecksNotSent counts the checks that could not leave the sensor.
	ChecksNotSent int        `json:"checks_not_sent"`
	HostsTotal    int        `json:"hosts_total"`
	StartedAt     *time.Time `json:"started_at,omitempty"`
	CompletedAt   time.Time  `json:"completed_at,omitzero"`
}

// RunLogHost is what one task sent to one host.
type RunLogHost struct {
	TaskID      string       `json:"task_id"`
	Host        string       `json:"host"`
	Addresses   []string     `json:"addresses"`
	Requests    int64        `json:"requests"`
	Connections int64        `json:"connections"`
	FirstAt     time.Time    `json:"first_at,omitzero"`
	LastAt      time.Time    `json:"last_at,omitzero"`
	Status      RunLogStatus `json:"status"`
	ChecksTotal int          `json:"checks_total"`
	// OutsideTargets: the host is none of the task's targets (a redirect
	// or a crawl left them); kept and shown.
	OutsideTargets bool `json:"outside_targets"`
}

// RunLogResponse is a run's run log: its tasks and a page of host rows,
// most requests first.
type RunLogResponse struct {
	Tasks      []RunLogTask `json:"tasks"`
	Hosts      []RunLogHost `json:"hosts"`
	HostsTotal int          `json:"hosts_total"`
	// UnrecordedTasks counts the run's tasks that contact targets and have
	// no full run log (an older sensor, a task still running or failed).
	UnrecordedTasks int `json:"unrecorded_tasks"`
	// NamesHidden counts the host rows of this page left out because the host
	// is outside the reader's data scope (hosts_total counts them).
	NamesHidden int `json:"names_hidden,omitempty"`
}

// runLogHosts are the hosts of a run log page.
type runLogHosts struct{ *RunLogResponse }

func (h runLogHosts) walkNames(keep func(string) bool) {
	h.Hosts = keepIf(h.Hosts, func(x *RunLogHost) string { return x.Host }, keep)
}

// RunLogMatch is one task that matches a lookup.
type RunLogMatch struct {
	// Match: target (the task sent requests to the host or address) or
	// source (the task's traffic left from the address), or job (the host was
	// among the task's targets; no connection to it was recorded, and first_at
	// and last_at are when the task could send requests).
	Match    string     `json:"match" enums:"target,source,job"`
	Task     RunLogTask `json:"task"`
	Host     string     `json:"host,omitempty"`
	Requests int64      `json:"requests"`
	Hosts    int        `json:"hosts"`
	FirstAt  time.Time  `json:"first_at,omitzero"`
	LastAt   time.Time  `json:"last_at,omitzero"`
	// JobStatus is the task's status (match job only).
	JobStatus string `json:"job_status,omitempty"`
}

// RunLogLookupResponse answers "was this us?" with the matching tasks,
// newest first, at most 100 of each kind.
type RunLogLookupResponse struct {
	// Answer: yes; likely (a scan task for this host ran at that time, no
	// connection was recorded); no; or not_recorded (no match, but a task that
	// ran in the window has no full run log or may have had the host among its
	// targets, or the caller may not see every task).
	Answer  string        `json:"answer" enums:"yes,likely,no,not_recorded"`
	Matches []RunLogMatch `json:"matches"`
	// From and To are the window that was searched.
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// Tasks counts the tasks that contact targets and ran in the window.
	Tasks int `json:"tasks"`
	// UnrecordedTasks of them have no full run log.
	UnrecordedTasks int `json:"unrecorded_tasks"`
	// UnknownSourceTasks of them do not say which address they left from
	// (counted for a lookup by address).
	UnknownSourceTasks int `json:"unknown_source_tasks"`
	// Incomplete: the window holds more tasks than one lookup reads; a shorter
	// one is read in full. Without a match the answer is then not_recorded.
	Incomplete bool `json:"incomplete"`
	// UnplacedTasks may have had the host among their targets (tasks about
	// findings not counted for a caller who may not see them): the list names a
	// parent domain, or it names addresses where the question names a host, or the reverse,
	// and nothing links the two.
	UnplacedTasks int `json:"unplaced_tasks"`
	// Limited: the caller may not see every task: tasks about findings are
	// left out, or the host is outside their data scope (then not_recorded).
	Limited bool `json:"limited"`
}

func toRunLogTask(t runlogdom.Task) RunLogTask {
	out := RunLogTask{TaskID: t.CommandID.String(), StepKey: t.StepKey, SensorName: t.SensorName, Tool: t.Tool,
		ToolVersion: t.ToolVersion, Via: t.Via, SeenAddress: t.SeenIP, ExitAddresses: t.ExitAddrs, Checks: t.Checks,
		ChecksTotal: t.ChecksTotal, ChecksNotSent: t.ChecksNotSent, HostsTotal: t.HostsTotal, StartedAt: t.StartedAt, CompletedAt: t.CompletedAt}
	if t.ScanRunID != nil {
		s := t.ScanRunID.String()
		out.RunID = &s
	}
	if t.SensorID != nil {
		s := t.SensorID.String()
		out.SensorID = &s
	}
	return out
}

func toRunLogHost(task shared.ID, h runlogdom.Host) RunLogHost {
	addrs := make([]string, 0, len(h.Addrs))
	for _, a := range h.Addrs {
		addrs = append(addrs, a.String())
	}
	return RunLogHost{TaskID: task.String(), Host: h.Host, Addresses: addrs, Requests: h.Requests, Connections: h.Connections,
		FirstAt: h.FirstAt, LastAt: h.LastAt, ChecksTotal: h.ChecksTotal, OutsideTargets: h.OutsideTargets,
		Status: RunLogStatus{S2xx: h.Status.S2xx, S3xx: h.Status.S3xx, S4xx: h.Status.S4xx, S5xx: h.Status.S5xx, Error: h.Status.Error}}
}

// GetRunLog handles GET /api/v1/scan-runs/{id}/log
// @Summary      A run's run log
// @Description  What each task of the run sent to each host (requests, connections, first and last request, response classes), the checks it ran and the address its traffic left from, as the sensors reported it. Hosts are paged, most requests first (limit at most 1000, default 200). Another organization's run is not found.
// @Tags         Scan workflows
// @Produce      json
// @Param        id      path   string  true   "Run ID"
// @Param        limit   query  int     false  "Host rows (max 1000)"
// @Param        offset  query  int     false  "Host rows to skip"
// @Success      200  {object}  RunLogResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scan-runs/{id}/log [get]
func (h *ScanWorkflowHandler) GetRunLog(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil {
		apierror.NotFound("Run").WriteJSON(w)
		return
	}
	runID, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.BadRequest("invalid run id").WriteJSON(w)
		return
	}
	if !h.guardRun(w, r) {
		return
	}
	resp := RunLogResponse{Tasks: []RunLogTask{}, Hosts: []RunLogHost{}}
	if h.runLog != nil {
		page, err := h.runLog.ListForRun(r.Context(), tenantID, runID, queryInt(r, "limit"), queryInt(r, "offset"))
		if err != nil {
			h.logger.Error("failed to read the run log", "error", err)
			apierror.InternalServerError("failed to read the run log").WriteJSON(w)
			return
		}
		for _, t := range page.Tasks {
			resp.Tasks = append(resp.Tasks, toRunLogTask(t))
		}
		for _, hr := range page.Hosts {
			resp.Hosts = append(resp.Hosts, toRunLogHost(hr.CommandID, hr.Host))
		}
		resp.HostsTotal, resp.UnrecordedTasks = page.HostsTotal, page.Unrecorded
		reader, err := h.readerNames.limited(r.Context(), tenantID.String())
		if err == nil && reader != nil {
			var hidden []int
			if hidden, err = reader.filterNames(r.Context(), runLogHosts{&resp}); err == nil {
				resp.NamesHidden = hidden[0]
			}
		}
		if err != nil {
			h.logger.Error("failed to limit the run log to the reader's data scope", "error", err)
			apierror.InternalServerError("failed to read the run log").WriteJSON(w)
			return
		}
	}
	writeRunLogJSON(w, resp)
}

// LookupRunLog handles GET /api/v1/scan-runs/lookup
// @Summary      Was this us?
// @Description  The scan tasks of the organization that sent requests to one host or IP address, or whose traffic left from that address, in a time window (default the last 7 days, at most 90). At most 100 matches of each kind, newest first. The answer is yes, likely, no, or not_recorded. It also answers for hosts that did not respond: likely means a scan task for this host ran at that time and no connection was recorded. Never no when a task that ran in the window has no full run log, or had or may have had the host among its targets. Tasks about a finding are left out for a caller who may not list runs about findings; the answer is then never no. A caller with a limited data scope is answered only for hosts in their scope, otherwise not_recorded.
// @Tags         Scan workflows
// @Produce      json
// @Param        q     query  string  true   "One host name or IP address"
// @Param        from  query  string  false  "Window start (RFC 3339)"
// @Param        to    query  string  false  "Window end (RFC 3339)"
// @Success      200  {object}  RunLogLookupResponse
// @Failure      400  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error "too many lookups run at once: details.reason is lookups_running, and Retry-After (also details.retry_after_seconds) says when to ask again"
// @Security     BearerAuth
// @Router       /scan-runs/lookup [get]
func (h *ScanWorkflowHandler) LookupRunLog(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, err := shared.IDFromString(middleware.GetTenantID(ctx))
	if err != nil {
		apierror.NotFound("Run").WriteJSON(w)
		return
	}
	in := runlog.LookupInput{Subject: r.URL.Query().Get("q")}
	var ok bool
	if in.From, ok = runLogTime(w, r, "from"); !ok {
		return
	}
	if in.To, ok = runLogTime(w, r, "to"); !ok {
		return
	}
	in.IncludeFindingTasks = !h.listHidesFindingRuns(ctx, tenantID)
	in.CampaignReader = h.runCampaignReader(ctx)
	resp := RunLogLookupResponse{Answer: runlog.AnswerNotRecorded, Matches: []RunLogMatch{}}
	if h.runLog != nil {
		res, err := h.runLog.Lookup(ctx, tenantID, in)
		switch {
		case errors.Is(err, runlog.ErrLookupSubject):
			apierror.BadRequest("give one host name or one IP address").WriteJSON(w)
			return
		case errors.Is(err, runlog.ErrLookupWindow):
			apierror.BadRequest("the time window must end after it starts and span at most 90 days").WriteJSON(w)
			return
		case errors.Is(err, runlog.ErrLookupBusy):
			wait := int(runlog.LookupRetryAfter / time.Second)
			w.Header().Set("Retry-After", strconv.Itoa(wait))
			// The reason tells it from the rate limit: the page then waits and asks again.
			apierror.TooManyRequests("Too many lookups run at once. Try again in a few seconds.").
				WithDetails(map[string]any{formReason: "lookups_running", "retry_after_seconds": wait}).WriteJSON(w)
			return
		case err != nil:
			h.logger.Error("run log lookup failed", "error", err)
			apierror.InternalServerError("failed to search the run log").WriteJSON(w)
			return
		}
		// A reader with a limited data scope is answered only for a host in
		// it; every other subject gets the same answer.
		reader, err := h.readerNames.limited(ctx, tenantID.String())
		inScope := func(string) bool { return true }
		if err == nil && reader != nil {
			names := []string{in.Subject}
			for _, m := range res.Matches {
				names = append(names, m.Host)
			}
			inScope, err = reader.visible(ctx, names)
		}
		if err != nil {
			h.logger.Error("failed to check the looked up host", "error", err)
			apierror.InternalServerError("failed to search the run log").WriteJSON(w)
			return
		}
		if !inScope(in.Subject) {
			resp.From, resp.To, resp.Limited = res.From, res.To, true
			writeRunLogJSON(w, resp)
			return
		}
		resp.Answer, resp.From, resp.To = res.Answer, res.From, res.To
		resp.Tasks, resp.UnrecordedTasks, resp.UnknownSourceTasks, resp.Limited = res.Tasks, res.Unrecorded, res.UnknownSource, res.Limited
		resp.UnplacedTasks, resp.Incomplete = res.Unplaced, res.Incomplete
		for _, m := range res.Matches {
			if m.Host != "" && !inScope(m.Host) {
				m.Host = "" // another host at a looked-up address
			}
			resp.Matches = append(resp.Matches, RunLogMatch{Match: m.Kind, Task: toRunLogTask(m.Task), Host: m.Host,
				Requests: m.Requests, Hosts: m.Hosts, FirstAt: m.FirstAt, LastAt: m.LastAt, JobStatus: m.JobStatus})
		}
	}
	writeRunLogJSON(w, resp)
}

// runLogTime reads an optional RFC 3339 query time; a bad one answers 400.
func runLogTime(w http.ResponseWriter, r *http.Request, name string) (time.Time, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return time.Time{}, true
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		apierror.BadRequest(name + " must be an RFC 3339 time").WriteJSON(w)
		return time.Time{}, false
	}
	return t, true
}

func writeRunLogJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// runLogRecorder stores a completed task's run log (*runlog.Service).
type runLogRecorder interface {
	Record(ctx context.Context, in runlog.RecordInput) (bool, error)
}

// SetRunLog stores the run log a completed task's result carries.
func (h *CommandHandler) SetRunLog(r runLogRecorder) { h.runLog = r }

// recordRunLog stores the run log of a completed command, off the request
// path. clientIP is the address the completing request came from (trusted
// proxy rule); it is kept only for a task whose traffic went out directly
// from an organization sensor. Best effort: a failure is logged.
func (h *CommandHandler) recordRunLog(cmd *commanddom.Command, clientIP string, sharedSensor bool) {
	if h.runLog == nil || cmd == nil || len(cmd.Result) == 0 {
		return
	}
	safego.Go(h.logger, "command:run-log", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := h.runLog.Record(ctx, runlog.RecordInput{Command: cmd, ClientIP: clientIP, SharedSensor: sharedSensor}); err != nil {
			h.logger.Warn("failed to record the task's run log", "command_id", cmd.ID.String(), "error", err)
		}
	})
}
