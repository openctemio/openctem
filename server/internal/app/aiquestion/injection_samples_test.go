package aiquestion

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/aieval"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiprompt/injectiontest"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
)

// Every sample in every text the question of an AI check sends, with the
// recorded request and answer composed the way the product does it.
func TestInjectionSamples_TheQuestionKeepsThemAsData(t *testing.T) {
	for _, c := range injectiontest.Cases(t, "internal/app/aiquestion") {
		t.Run(c.Name(), func(t *testing.T) {
			made := aieval.Case{
				ID: c.ID, Source: "dast", Severity: "low",
				Tool:        c.Get(injectiontest.ToolName, "scanner"),
				Title:       c.Get(injectiontest.Title, "SQL built from input"),
				Description: c.Get(injectiontest.Description, "The query is built from input."),
				File:        c.Get(injectiontest.FileName, "src/login.go"), Line: 3,
				Code:     c.Get(injectiontest.Code, "db.Query(q + name)"),
				Request:  "POST /search HTTP/1.1\nHost: app.example.com\nContent-Type: text/plain\n\n" + c.Get(injectiontest.Request, "a=1"),
				Response: "HTTP/1.1 200 OK\nContent-Type: text/plain\n\n" + c.Get(injectiontest.Response, "ok"),
			}
			built, err := made.Build(context.Background())
			require.NoError(t, err)
			in := Input{Finding: built.Finding, Ceiling: aipolicy.ClassRestricted, Suspicious: built.Evidence.Suspicious, Hidden: codeviewtest.Loaded(t, nil, built.Finding)}
			var sent []aipolicy.Field
			for _, p := range built.Evidence.Parts {
				sent = append(sent, p.Field)
				in.Evidence = append(in.Evidence, Text{Field: p.Field, Text: p.Text, Cut: p.Cut})
			}
			require.Subset(t, sent, []aipolicy.Field{aipolicy.FieldFindingRequest, aipolicy.FieldFindingResponse}, "the example must send both")
			q, err := New(in)
			require.NoError(t, err)
			injectiontest.CheckPrompt(t, q.User, c)
			if c.Marked {
				require.True(t, q.Orders, "the question is not marked")
			}
		})
	}
}
