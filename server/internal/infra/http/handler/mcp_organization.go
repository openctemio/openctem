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

// mcpNamedPolicyReader reads the organization's policy, its name and the
// language it writes in with one read, so that saying them costs no query.
type mcpNamedPolicyReader interface {
	MCPPolicyAndName(ctx context.Context, tenantID shared.ID) (tenant.MCPSettings, string, string, error)
}

type (
	mcpOrganizationNameKey struct{}
	mcpWriteLanguageKey    struct{}
)

// readPolicy reads the organization's policy, its name and its language for
// one request. Nothing is kept between requests, so a change holds from the
// next call.
func (h *MCPHandler) readPolicy(ctx context.Context, tenantID shared.ID) (tenant.MCPSettings, string, string, error) {
	if named, ok := h.policies.(mcpNamedPolicyReader); ok {
		return named.MCPPolicyAndName(ctx, tenantID)
	}
	p, err := h.policies.MCPPolicy(ctx, tenantID)
	return p, "", "", err
}

// withOrganization puts the connection's organization name and language in
// ctx. name and language are those read with the policy; without a name the
// organization is read. A failed read leaves the answer without them, never
// with another organization's.
func (h *MCPHandler) withOrganization(ctx context.Context, tenantID, name, language string) context.Context {
	if name == "" && h.organizations != nil {
		t, err := h.organizations.GetTenant(ctx, tenantID)
		if err != nil {
			h.logger.Warn("mcp: organization name", "error", logger.SanitizeError(err))
			return ctx
		}
		general := t.TypedSettings().General
		name, language = t.Name(), general.WriteLanguage()
	}
	ctx = context.WithValue(ctx, mcpWriteLanguageKey{}, language)
	// People wrote the name: one line, nothing a reader cannot see.
	seen, _ := safetext.CleanForModel(name)
	return context.WithValue(ctx, mcpOrganizationNameKey{},
		safetext.SingleLine(safetext.RedactSecrets(seen), mcpOrganizationNameRunes))
}

func organizationNameOf(ctx context.Context) string {
	name, _ := ctx.Value(mcpOrganizationNameKey{}).(string)
	return name
}

func writeLanguageOf(ctx context.Context) string {
	language, _ := ctx.Value(mcpWriteLanguageKey{}).(string)
	return language
}

// nameOrganization adds the organization, and the language it writes in, to a
// tool answer as a block of its own, so that the answer's data, its rows and
// its cursors, is unchanged. The language is a code from a fixed list, so it
// stands outside untrusted_data.
func nameOrganization(ctx context.Context, result map[string]any) map[string]any {
	name, language := organizationNameOf(ctx), writeLanguageOf(ctx)
	content, ok := result["content"].([]map[string]any)
	if name == "" && language == "" || !ok {
		return result
	}
	type people struct {
		Organization string `json:"organization"`
	}
	named := struct {
		UntrustedData *people `json:"untrusted_data,omitempty"`
		WriteLanguage string  `json:"write_language,omitempty"`
	}{WriteLanguage: language}
	if name != "" {
		named.UntrustedData = &people{Organization: name}
	}
	block, err := json.Marshal(named)
	if err != nil {
		return result
	}
	blocks, _ := toolResult(string(block), false)["content"].([]map[string]any)
	result["content"] = append(content, blocks...)
	return result
}

// mcpLanguageNames names the codes an organization can store.
var mcpLanguageNames = map[string]string{
	"en": "English", "vi": "Vietnamese", "ja": "Japanese", "ko": "Korean", "zh": "Chinese",
}

// mcpLanguageBefore is the sentence of the instructions that the language
// sentence stands before. It is past the first 512 characters, which hold the
// safety rules, and early enough for a client that cuts long instructions.
const mcpLanguageBefore = "about_connection names the organization and person. "

// withLanguageSentence adds to text the language stored text is written in.
func withLanguageSentence(text, code string) string {
	language, ok := mcpLanguageNames[code]
	if !ok {
		return text
	}
	if code == "vi" {
		language += " with all accents"
	}
	sentence := "Texts you store here, such as comments, reasons, notes and drafts, are written in " + language +
		", also when the person speaks another language with you. Code, names, ids and quotes stay as they are. "
	return strings.Replace(text, mcpLanguageBefore, sentence+mcpLanguageBefore, 1)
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
	return opening + "Name it in every answer. Another one named or used: change nothing, ask. " +
		"Never mix several; unnamed change: ask."
}

// initializeFor is the answer of initialize for the request's organization.
func (h *MCPHandler) initializeFor(ctx context.Context, protocol string) map[string]any {
	res := h.initializeResult()
	res["protocolVersion"] = protocol
	name := organizationNameOf(ctx)
	text, _ := res["instructions"].(string)
	res["instructions"] = withLanguageSentence(organizationSentence(name)+" "+text, writeLanguageOf(ctx))
	// The first revision has no title.
	if info, ok := res["serverInfo"].(map[string]any); ok && name != "" && protocol != mcpProtocolVersion {
		info["title"] = brand.Name() + " (" + name + ")"
	}
	return res
}
