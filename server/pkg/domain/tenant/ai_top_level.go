package tenant

// The top data class (restricted: evidence, code, pentest write-ups) and the
// connection it may go to. One rule for the assistant, the AI check and the AI
// agents (docs/architecture/ai-use-cases.md):
//
//   - The organization's own provider may get it. The platform's model may get it
//     only while the platform administrator's mark as internal is in force.
//   - The choice counts for the connection it was made for. After another provider,
//     address, model or mark the class falls back to internal until an administrator
//     chooses restricted again.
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

// GetsTopLevel reports whether the choice counts for the connection. nil counts for
// none: a choice for the platform's model from before it needed the mark.
func (c AIConnection) GetsTopLevel(t *AITopLevel) bool {
	switch {
	case t == nil:
		return false
	case c.ID == AIConnectionWorker:
		// The organization's own machine: it gets what the organization chose.
		return true
	case t.Connection != c.ID:
		return false
	}
	return c.MayHaveTopLevel() && t.Provider == c.Provider && t.BaseURL == c.BaseURL && t.Model == c.Model && t.Mark == c.Mark
}
