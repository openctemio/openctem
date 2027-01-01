package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/aieval"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	"github.com/openctemio/openctem/server/internal/app/aiquestion"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/codesecret"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const maxAnswerTokens = 2000

var errCut = errors.New("the answer was cut at the token limit")

// product asks the way the platform does: its question, its reading of the
// answer, and a second question where it asks one.
func product(p llm.Provider) aieval.Asker {
	return func(ctx context.Context, q aieval.Question) (aieval.Answer, error) {
		var out aieval.Answer
		first, err := once(ctx, p, q, &out)
		if err != nil {
			return out, err
		}
		decided := first
		if aicheck.AskTwice(string(q.Finding.Severity()), false) && first.Verdict != aicheck.CannotTell {
			second, err := once(ctx, p, q, &out)
			if err != nil {
				return out, fmt.Errorf("second question: %w", err)
			}
			decided = aicheck.Second(first, second)
		}
		out.Verdict, out.Why = aieval.Verdict(decided.Verdict), string(decided.Why)
		return out, nil
	}
}

// question is the platform's question about a case, masked in full.
func question(q aieval.Question) (*aiquestion.Question, error) {
	masker, err := maskerOf(q.Finding)
	if err != nil {
		return nil, err
	}
	leaks, err := codeview.Load(context.Background(), noSecrets{}, []*vulnerability.Finding{q.Finding})
	if err != nil {
		return nil, err
	}
	in := aiquestion.Input{Hidden: leaks, Finding: q.Finding, Masker: masker, Ceiling: aipolicy.ClassRestricted, Notes: q.Evidence.Notes(aipolicy.ClassRestricted),
		Suspicious: q.Evidence.Suspicious || aiprompt.CleanStored(codesecret.Mask(q.Finding.Snippet(), q.Finding.FilePath()), q.Finding.FilePath()).Suspicious,
		Enough: func(code bool) (bool, []aipolicy.Field) {
			return q.Evidence.FalsePositivePossible(q.Finding, code)
		}}
	for _, part := range q.Evidence.Parts {
		in.Evidence = append(in.Evidence, aiquestion.Text{Field: part.Field, Text: part.Text, Cut: part.Cut})
	}
	return aiquestion.New(in)
}

// noSecrets: the cases of the set are made up, and no leaked secret is stored
// for them.
type noSecrets struct{}

func (noSecrets) SecretPlaces(context.Context, shared.ID, []codeview.File) ([]codeview.Place, error) {
	return nil, nil
}

// maskerOf masks everything, as for an organization that owns the example
// domains.
func maskerOf(f *vulnerability.Finding) (*aimask.Masker, error) {
	key := make([]byte, aimask.KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	m, err := aimask.New(key, aimask.FullPolicy())
	if err != nil {
		return nil, err
	}
	names := aimask.CodeNames(aiprompt.CleanStored(codesecret.Mask(f.Snippet(), f.FilePath()), f.FilePath()).Text, f.FilePath())
	m.CheckedNames(names, []string{"example.com", "example.org", "example.net"})
	return m, nil
}

func once(ctx context.Context, p llm.Provider, q aieval.Question, out *aieval.Answer) (aicheck.Decided, error) {
	asked, err := question(q)
	if err != nil {
		return aicheck.Decided{}, err
	}
	resp, err := p.Complete(ctx, llm.CompletionRequest{SystemPrompt: asked.System, UserPrompt: asked.User, MaxTokens: maxAnswerTokens, JSONMode: true})
	if resp != nil {
		out.Model = resp.Model
		if resp.TotalTokens > 0 {
			out.Tokens += resp.TotalTokens
		} else {
			// About four bytes are one token.
			out.Tokens += (len(asked.System) + len(asked.User) + len(resp.Content)) / 4
			out.Estimated = true
		}
	}
	switch {
	case err != nil:
		return aicheck.Decided{}, err
	case resp == nil:
		return aicheck.Decided{}, errors.New("no answer")
	case resp.Cut():
		return aicheck.Decided{}, errCut
	}
	return asked.Read(resp.Content).Decided, nil
}
