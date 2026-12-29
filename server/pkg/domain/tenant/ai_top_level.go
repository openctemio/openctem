package tenant

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

// The top data class (restricted: evidence, code, pentest write-ups) and the
// connection it may go to. One rule for the assistant, the AI check and the AI
// agents (docs/architecture/ai-use-cases.md):
//
//   - The organization's own provider may get it. The platform's model may get it
//     only while the platform administrator's mark as internal is in force.
//   - The choice counts for the connection it was made for. After another provider,
//     address, model or mark the class falls back to internal until an administrator
//     chooses restricted again.
//   - A choice for the platform's model from before this rule is kept until that
//     connection changes, and the settings page asks to confirm it.
//
// Masking is another setting (AIRealDataGrant): what is masked is masked at every
// class.

// AITopLevel is the connection restricted was chosen for.
type AITopLevel struct {
	Connection AIConnectionID `json:"connection"`
	Provider   LLMProvider    `json:"provider,omitempty"`
	BaseURL    string         `json:"base_url,omitempty"`
	Model      string         `json:"model,omitempty"`
	Mark       string         `json:"mark,omitempty"`
	// Kept is a choice for the platform's model from before it needed the mark;
	// Platform is that model's AIConnection.Platform (empty: not known yet).
	Kept     bool   `json:"kept,omitempty"`
	Platform string `json:"platform,omitempty"`
}

// MayHaveTopLevel reports whether restricted can be chosen for the connection.
func (c AIConnection) MayHaveTopLevel() bool {
	switch c.ID {
	case AIConnectionOwn:
		return true
	case AIConnectionPlatform:
		return c.Mark != ""
	}
	return false
}

// ChosenTopLevel is what a choice of restricted for the connection stores.
func (c AIConnection) ChosenTopLevel() *AITopLevel {
	return &AITopLevel{Connection: c.ID, Provider: c.Provider, BaseURL: c.BaseURL, Model: c.Model, Mark: c.Mark}
}

// GetsTopLevel reports whether the choice counts for the connection. nil, a choice
// from a version that did not store the connection, counts for none.
func (c AIConnection) GetsTopLevel(t *AITopLevel) bool {
	switch {
	case t == nil:
		return false
	case c.ID == AIConnectionWorker:
		// The organization's own machine: it gets what the organization chose.
		return true
	case t.Connection != c.ID:
		return false
	case t.Kept:
		return c.ID == AIConnectionPlatform && (t.Platform == "" || t.Platform == c.Platform)
	}
	return c.MayHaveTopLevel() && t.Provider == c.Provider && t.BaseURL == c.BaseURL && t.Model == c.Model && t.Mark == c.Mark
}

// PlatformConnectionName names the platform's provider, address and model without
// saying them. moves is how often they were changed: going back to an earlier one is
// another connection.
func PlatformConnectionName(provider, baseURL, model string, moves int) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{provider, baseURL, model, strconv.Itoa(moves)}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// AITopLevelRepository completes the kept choices.
type AITopLevelRepository interface {
	// NameKeptTopLevels writes platform (AIConnection.Platform) into every kept
	// choice that does not name one yet, in every organization, and lowers the kept
	// ones that name another to internal. It returns how many organizations changed.
	NameKeptTopLevels(ctx context.Context, platform string) (int64, error)
}
