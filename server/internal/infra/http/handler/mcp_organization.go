package handler

// A connection works in one organization (the one its person chose when they
// allowed the application), and a person with several connections has to
// know which answer is from where. initialize says it, and every tool
// answer carries the name (docs/architecture/mcp-authorization.md).

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"unicode"

	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// mcpOrganizationNameRunes bounds the name. It is short so that the sentence
// that names it leaves room in the first 512 characters of the instructions.
const mcpOrganizationNameRunes = 60

// mcpNamedPolicyReader reads the organization's policy and its name in one
// read, so that naming the organization costs no other query.
type mcpNamedPolicyReader interface {
	MCPPolicyAndName(ctx context.Context, tenantID shared.ID) (tenant.MCPSettings, string, error)
}

// mcpBlockText is the type of a text block, and the key that holds its text.
const mcpBlockText = "text"

type mcpOrganizationNameKey struct{}

// readPolicy reads the organization's policy, and its name, for one request.
// Nothing is kept between requests, so a rename holds from the next call.
func (h *MCPHandler) readPolicy(ctx context.Context, tenantID shared.ID) (tenant.MCPSettings, string, error) {
	if named, ok := h.policies.(mcpNamedPolicyReader); ok {
		return named.MCPPolicyAndName(ctx, tenantID)
	}
	p, err := h.policies.MCPPolicy(ctx, tenantID)
	return p, "", err
}

// withOrganizationName puts the connection's organization name in ctx. name is
// the one read with the policy; without one the organization is read. A failed
// read leaves the answer without a name, never with another one.
func (h *MCPHandler) withOrganizationName(ctx context.Context, tenantID, name string) context.Context {
	if name == "" && h.organizations != nil {
		t, err := h.organizations.GetTenant(ctx, tenantID)
		if err != nil {
			h.logger.Warn("mcp: organization name", "error", logger.SanitizeError(err))
			return ctx
		}
		name = t.Name()
	}
	// People wrote the name: one line, nothing a reader cannot see.
	seen, _ := safetext.CleanForModel(name)
	return context.WithValue(ctx, mcpOrganizationNameKey{},
		safetext.SingleLine(safetext.RedactSecrets(seen), mcpOrganizationNameRunes))
}

func organizationNameOf(ctx context.Context) string {
	name, _ := ctx.Value(mcpOrganizationNameKey{}).(string)
	return name
}

// nameOrganization adds the organization to a tool answer as a block of its
// own, so that the answer's data, its rows and its cursors, is unchanged.
func nameOrganization(ctx context.Context, result map[string]any) map[string]any {
	name := organizationNameOf(ctx)
	content, ok := result["content"].([]map[string]any)
	if name == "" || !ok {
		return result
	}
	var named struct {
		UntrustedData struct {
			Organization string `json:"organization"`
		} `json:"untrusted_data"`
	}
	named.UntrustedData.Organization = name
	block, err := json.Marshal(named)
	if err != nil {
		return result
	}
	result["content"] = append(content, map[string]any{"type": mcpBlockText, mcpBlockText: string(block)})
	return result
}

// organizationSentence opens the instructions. The name stands in trusted
// text there, so nothing that could end its quotation or format the text is
// kept. Without a name the model is told where to read it.
func organizationSentence(name string) string {
	name = strings.TrimSpace(strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Quotation_Mark, r) && r != '\'' && r != '’' || strings.ContainsRune("\\`<>[]{}*#|~", r) {
			return -1
		}
		return r
	}, name)), " "))
	opening := "This is organization " + strconv.Quote(name) + ", whatever the connection is called. "
	if name == "" {
		opening = "This connection is one organization, whatever it is called: call about_connection for its name. "
	}
	return opening + "Name it in every answer. The person named or you used another one: change nothing, ask. " +
		"Several: never mix them; none named for a change: ask."
}

// initializeFor is the answer of initialize for the request's organization.
func (h *MCPHandler) initializeFor(ctx context.Context, protocol string) map[string]any {
	res := h.initializeResult()
	res["protocolVersion"] = protocol
	name := organizationNameOf(ctx)
	text, _ := res["instructions"].(string)
	res["instructions"] = organizationSentence(name) + " " + text
	// The first revision has no title.
	if info, ok := res["serverInfo"].(map[string]any); ok && name != "" && protocol != mcpProtocolVersion {
		info["title"] = brand.Name() + " (" + name + ")"
	}
	return res
}
