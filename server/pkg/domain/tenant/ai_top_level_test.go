package tenant

import "testing"

// Who may choose the top data class, and which connections get it afterwards.
func TestTopLevel_CountsForTheConnectionItWasChosenFor(t *testing.T) {
	own := AIConnection{ID: AIConnectionOwn, Provider: "openai_compatible", BaseURL: "https://ai.example.org/v1", Model: "m1"}
	marked := AIConnection{ID: AIConnectionPlatform, Mark: "mark-1"}
	plain := AIConnection{ID: AIConnectionPlatform}
	with := func(c AIConnection, f func(*AIConnection)) AIConnection { f(&c); return c }

	for name, tc := range map[string]struct {
		c    AIConnection
		want bool
	}{
		"own provider": {own, true}, "marked platform model": {marked, true}, "platform model": {plain, false},
		"worker": {AIWorkerConnection(), false}, "none": {AIConnection{}, false},
	} {
		if got := tc.c.MayHaveTopLevel(); got != tc.want {
			t.Errorf("%s: may be chosen = %v, want %v", name, got, tc.want)
		}
	}

	for name, tc := range map[string]struct {
		chosen *AITopLevel
		c      AIConnection
		want   bool
	}{
		"own: the same":              {own.ChosenTopLevel(), own, true},
		"own: another provider":      {own.ChosenTopLevel(), with(own, func(c *AIConnection) { c.Provider = "openai" }), false},
		"own: another address":       {own.ChosenTopLevel(), with(own, func(c *AIConnection) { c.BaseURL = "https://other.example.org/v1" }), false},
		"own: another model":         {own.ChosenTopLevel(), with(own, func(c *AIConnection) { c.Model = "m2" }), false},
		"own, now the platform's":    {own.ChosenTopLevel(), marked, false},
		"marked: the same":           {marked.ChosenTopLevel(), marked, true},
		"marked: a new mark":         {marked.ChosenTopLevel(), with(marked, func(c *AIConnection) { c.Mark = "mark-2" }), false},
		"marked: the mark is gone":   {marked.ChosenTopLevel(), plain, false},
		"marked, now own":            {marked.ChosenTopLevel(), own, false},
		"stamp without a mark":       {plain.ChosenTopLevel(), plain, false},
		"nothing chosen":             {nil, own, false},
		"nothing chosen, on worker":  {nil, AIWorkerConnection(), false},
		"worker gets what is chosen": {own.ChosenTopLevel(), AIWorkerConnection(), true},
		"no connection":              {own.ChosenTopLevel(), AIConnection{}, false},
	} {
		if got := tc.c.GetsTopLevel(tc.chosen); got != tc.want {
			t.Errorf("%s: gets it = %v, want %v", name, got, tc.want)
		}
	}
}
