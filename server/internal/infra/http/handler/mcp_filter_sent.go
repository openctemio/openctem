package handler

import (
	"context"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// A connected application may not filter, search or sort findings by what it is
// not sent (docs/specs/mcp-finding-details.md, R32 to R35). filterCaller hands
// the fields it may use to every read of findings, which refuses the others;
// filtersByWhatIsSent says it in words before.

// filterFields are the fields the caller may filter findings by, nil for all.
// The assistant of the console acts for a person who sees them.
func (h *MCPHandler) filterFields(ctx context.Context) *filterspec.Registry {
	if !middleware.IsDelegatedCredential(ctx) {
		return nil
	}
	return findingdetails.FilterFields(h.noDetails(ctx) == "")
}

// filtersByWhatIsSent refuses a filter or an order by a field the application
// may not use. The answer depends on the name of the field only, never on the
// value or on a finding. ofView: the filter is the one of a saved view.
func (h *MCPHandler) filtersByWhatIsSent(ctx context.Context, spec *filterspec.Spec, ofView bool) error {
	fields := h.filterFields(ctx)
	if fields == nil {
		return nil
	}
	used, sorts := "", false
	for _, l := range spec.Leaves() {
		if _, ok := fields.Field(l.Field); !ok && slices.Contains(findingdetails.GuardedFields(), l.Field) {
			used = l.Field
		}
	}
	for _, k := range spec.Sort {
		if used == "" && slices.Contains(findingdetails.GuardedFields(), k.Field) {
			used, sorts = k.Field, true
		}
	}
	if used == "" {
		return nil
	}
	why := "An application cannot "
	if ofView {
		why = "The saved view filters or sorts by " + used + ", so this application cannot use this view: an application cannot "
	}
	reason := h.noDetails(ctx)
	switch {
	case reason != "":
		return toolInputError{why + "filter or sort findings by file_path or description while it gets no details of findings. " + detailsHelp[reason]}
	case sorts:
		return toolInputError{why + "sort findings by " + used + "."}
	}
	return toolInputError{why + "filter findings by " + used + ", because parts of it are masked for it. Search the title, or read the findings."}
}

// searchNote says that a search left the file out, "" when it did not.
func (h *MCPHandler) searchNote(ctx context.Context, spec *filterspec.Spec) string {
	if strings.TrimSpace(spec.Q) == "" || !middleware.IsDelegatedCredential(ctx) {
		return ""
	}
	reason := h.noDetails(ctx)
	if reason == "" {
		return ""
	}
	return "The search did not look at the file or address of a finding, because this application gets no details of findings. " + detailsHelp[reason]
}
