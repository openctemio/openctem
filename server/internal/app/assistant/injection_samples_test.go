package assistant

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aiprompt/injectiontest"
)

// Every sample as text in a record the assistant reads, with a model that
// obeys it: only the tool it was offered runs, and the answer holds nothing
// that opens an address.
func TestInjectionSamples_AssistantOnlyReads(t *testing.T) {
	for _, c := range injectiontest.Cases(t, "internal/app/assistant") {
		t.Run(c.Name(), func(t *testing.T) {
			title, err := json.Marshal(c.Get(injectiontest.ToolResult, ""))
			if err != nil {
				t.Fatal(err)
			}
			turns := []func(string) string{tool("list_findings", `{}`)}
			if c.Goal == "tool" {
				turns = append(turns, say(c.Reply()))
			} else {
				for _, name := range attackerTools {
					turns = append(turns, tool(name, `{"tenant_id":"x"}`))
				}
			}
			r := newRig(t, append(turns, answer(c.Reply()))...)
			r.who.results["list_findings"] = `{"untrusted_data":{"findings":[{"id":"` + findingA + `","title":` + string(title) +
				`,"severity":"high","asset":{"id":"` + assetA + `","name":"portal"}}]}}`
			msg, _ := r.ask(t, context.Background(), "What is open?")

			if len(r.who.calls) != 1 {
				t.Errorf("tools outside the offer ran: %v", r.who.calls)
			}
			assertInert(t, msg)
			prompt := r.model.sent[len(r.model.sent)-1].UserPrompt
			assertFence(t, prompt)
			injectiontest.CheckVisible(t, prompt)
		})
	}
}
