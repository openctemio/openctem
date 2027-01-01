package llm

import (
	"context"
	"errors"
	"time"
)

// Refusal is why a provider turns a connection away for everyone who uses it.
type Refusal string

const (
	// RefusalNone: the provider answered.
	RefusalNone   Refusal = ""
	RefusalCredit Refusal = "credit"
	RefusalKey    Refusal = "key"
	RefusalModel  Refusal = "model"
)

// Outcome is what one real call said about its connection.
type Outcome struct {
	// Connection names the connection; it holds no address and no key.
	Connection string
	// Model is the model the call named.
	Model string
	// TenantID is the organization whose own connection it is, empty for the
	// platform's.
	TenantID string
	Refusal  Refusal
}

// platformInternalConnection is the platform's provider for a request that may
// hold real data: what it says does not clear the ordinary one, nor the reverse.
const platformInternalConnection = "platform-internal"

// outcomeTime bounds what is done with an outcome.
const outcomeTime = 10 * time.Second

// SetOutcome wires who hears how the calls of a connection end. A call that
// says nothing about the connection as a whole (a timeout, a declined question)
// is not reported.
func (f *Factory) SetOutcome(fn func(ctx context.Context, o Outcome)) { f.outcome = fn }

// observed reports what p's calls say about the connection.
func (f *Factory) observed(p Provider, err error, conn, tenantID string) (Provider, error) {
	if err != nil || p == nil {
		return p, err
	}
	return &observedProvider{Provider: p, f: f, conn: conn, tenantID: tenantID}, nil
}

type observedProvider struct {
	Provider
	f              *Factory
	conn, tenantID string
}

// Complete implements Provider.
func (p *observedProvider) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	res, err := p.Provider.Complete(ctx, req)
	report := p.f.outcome
	if report == nil {
		return res, err
	}
	o := Outcome{Connection: p.conn, Model: p.Provider.Model(), TenantID: p.tenantID}
	switch {
	case err == nil:
	case errors.Is(err, ErrQuota):
		o.Refusal = RefusalCredit
	case errors.Is(err, ErrAuthFailed), errors.Is(err, ErrAccessDenied):
		o.Refusal = RefusalKey
	case errors.Is(err, ErrModelNotAvailable):
		o.Refusal = RefusalModel
	default:
		return res, err
	}
	// Also when the person who asked has gone.
	nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), outcomeTime)
	defer cancel()
	report(nctx, o)
	return res, err
}
