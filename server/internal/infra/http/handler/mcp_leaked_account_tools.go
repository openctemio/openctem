package handler

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/integration"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// mcpLeakedAccountReader is the part of CredentialImportService that tells
// leaked accounts by name and count. SECURITY: this file is the one place
// where AI reads the exposure store (leaked_accounts_ai_guard_test.go). Only
// the fields of mcpLeakedAccount leave it: never a stored value or its mask,
// never where it leaked, never what kind of secret it was.
type mcpLeakedAccountReader interface {
	ListByIdentity(ctx context.Context, tenantID string, opts integration.CredentialListOptions, page, pageSize int) (*integration.IdentityListResult, error)
}

// leakStates are the states a leak can be asked for by.
var leakStates = strings.Fields("active in_progress resolved accepted false_positive")

type mcpLeakedAccount struct {
	Account         string         `json:"account"`
	Leaks           int            `json:"leaks"`
	States          map[string]int `json:"states"`
	HighestSeverity string         `json:"highest_severity"`
	FirstSeenAt     time.Time      `json:"first_seen_at,omitzero"`
	LastSeenAt      time.Time      `json:"last_seen_at,omitzero"`
}

func (h *MCPHandler) buildLeakedAccountTool() mcpTool {
	return mcpTool{
		Name: "list_leaked_accounts",
		Description: "The accounts of the organization found in leaks, worst first: the account name, how many leaks, their states and dates. " +
			"Passwords, their type and where they leaked are never sent; they are read in the console." + mcpUntrustedHint,
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"state":{"type":"string","enum":["active","in_progress","resolved","accepted","false_positive"],"description":"only leaks in this state (default all)"},` +
			`"search":{"type":"string","maxLength":100,"description":"part of the account name"},` + mcpPagingSchema + `}}`),
		Class:        aipolicy.ClassRestricted,
		RequiredPerm: string(permission.CredentialsRead),
		Module:       moduledom.ModuleCredentials,
		Found:        true,
		Find: []string{"leaked account", "leaked credentials", "leaked password", "breach",
			"tài khoản bị lộ", "lộ mật khẩu", "rò rỉ tài khoản"},
		call: h.toolListLeakedAccounts,
	}
}

type leakedAccountArgs struct {
	State  string `json:"state"`
	Search string `json:"search"`
	Page   int    `json:"page"`
	Limit  int    `json:"limit"`
}

func (h *MCPHandler) toolListLeakedAccounts(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a leakedAccountArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	var opts integration.CredentialListOptions
	if a.State != "" {
		if !slices.Contains(leakStates, a.State) {
			return nil, toolInputError{"state must be one of " + strings.Join(leakStates, ", ")}
		}
		opts.States = []string{a.State}
	}
	opts.Search = truncateQuery(strings.TrimSpace(a.Search), 100)
	page, limit := pageOf(a.Page, a.Limit)
	res, err := h.reads.Accounts.ListByIdentity(ctx, tenantID, opts, page, limit)
	if err != nil {
		return nil, err
	}
	rows := make([]mcpLeakedAccount, 0, len(res.Items))
	for _, x := range res.Items {
		rows = append(rows, mcpLeakedAccount{Account: x.Identity, Leaks: x.ExposureCount, States: x.States, HighestSeverity: x.HighestSeverity,
			FirstSeenAt: x.FirstSeenAt, LastSeenAt: x.LastSeenAt})
	}
	meta := pageMeta(pagination.Pagination{Page: page, PerPage: limit}, res.Total)
	meta[fieldLeftOut] = notSent("secret", "secret_type", "source")
	calculatedAt(meta)
	if u := h.consoleURL("/credentials", tenantID); u != "" {
		meta["console_url"] = u
	}
	h.noteScope(ctx, tenantID, meta)
	return untrustedResult(map[string]any{"accounts": rows}, meta), nil
}
