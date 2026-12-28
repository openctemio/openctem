// Package vialabel is the label on everything an AI agent or an API key
// does: which agent, and for whom (docs/architecture/via-label.md).
//
// The label is made from the credential of the request, never from anything
// the agent sent, and travels in the context. The database layer
// (postgres.DB) hands it to the transaction, where triggers write it on every
// row; a command needs no code for it.
package vialabel

import (
	"context"
	"net/url"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Kind is how the agent acts.
type Kind string

// Kinds, as stored in via_labels.kind.
const (
	// KindConnected: an application a person connected; it acts in their name.
	KindConnected Kind = "connected"
	// KindAIAgent: an AI agent with an account of its own.
	KindAIAgent Kind = "ai_agent"
	// KindAPIKey: an API key.
	KindAPIKey Kind = "api_key"
)

// Bounds of the stored names, in characters.
const (
	maxName      = 200
	maxPublisher = 253
	maxRef       = 2048
)

// Prefixes of the client ids the platform issues.
const (
	orgClientPrefix  = "octc_" // registered by the organization or the platform
	selfClientPrefix = "octd_" // registered by the application itself
)

// Label names an agent and the person it acted for, as they were then.
type Label struct {
	TenantID shared.ID
	Kind     Kind
	// PersonID is the person the agent acted for, or who answers for it when
	// it ran by itself (Automatic); nil when there is none.
	PersonID *shared.ID
	// Ref is the client id, the AI agent's id or the API key's id.
	Ref  string
	Name string
	// Publisher is the host that publishes the application, when known.
	Publisher string
	// Verified: somebody other than the application itself vouches for who
	// it is (its publisher's host, the organization or the platform).
	Verified bool
	// Suggested: a person applied what the agent suggested.
	Suggested bool
	// Automatic: nobody gave the agent this work (a schedule, an event, a
	// rule).
	Automatic bool
}

// Connected is the label of an application a person connected. The name is
// the application's own claim, so the publisher is taken from the client id.
func Connected(tenant, person shared.ID, clientID, name string) Label {
	l := Label{TenantID: tenant, Kind: KindConnected, PersonID: &person, Ref: clip(clientID, maxRef), Name: cleanName(name, "AI application")}
	switch {
	case strings.HasPrefix(clientID, orgClientPrefix):
		l.Verified = true
	case strings.HasPrefix(clientID, selfClientPrefix):
	default:
		if u, err := url.Parse(clientID); err == nil && u.Scheme == "https" && u.Hostname() != "" {
			l.Publisher, l.Verified = safetext.SingleLine(u.Hostname(), maxPublisher), true
		}
	}
	return l
}

// AIAgent is the label of an AI agent with an account of its own.
func AIAgent(tenant shared.ID, person *shared.ID, id shared.ID, name string) Label {
	return Label{TenantID: tenant, Kind: KindAIAgent, PersonID: person, Ref: id.String(), Name: cleanName(name, "AI agent"), Verified: true}
}

// APIKey is the label of an API key; person is its owner, nil for a key
// without one.
func APIKey(tenant shared.ID, person *shared.ID, keyID, name string) Label {
	return Label{TenantID: tenant, Kind: KindAPIKey, PersonID: person, Ref: clip(keyID, maxRef), Name: cleanName(name, "API key"), Verified: true}
}

// Valid reports whether l can be stored.
func (l Label) Valid() bool {
	return !l.TenantID.IsZero() && l.Kind != "" && l.Name != ""
}

type ctxKey struct{}

// With returns ctx carrying l.
func With(ctx context.Context, l Label) context.Context {
	return context.WithValue(ctx, ctxKey{}, l)
}

// From returns the label in ctx, if any.
func From(ctx context.Context) (Label, bool) {
	l, ok := ctx.Value(ctxKey{}).(Label)
	return l, ok
}

func cleanName(s, fallback string) string {
	if n := safetext.SingleLine(s, maxName); n != "" {
		return n
	}
	return fallback
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
