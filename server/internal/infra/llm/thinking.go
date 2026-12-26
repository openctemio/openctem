package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Model servers in one's own network answer in ways a hosted provider does not
// (docs/specs/ai-local-model.md): what is not the answer is taken off here, once.

var (
	thinkStart = regexp.MustCompile(`^<think(?:ing)?>`)
	thinkEnd   = regexp.MustCompile(`</think(?:ing)?>`)
	codeFence  = regexp.MustCompile("(?s)^```[A-Za-z0-9]*[ \\t]*\\r?\\n(.*)\\n[ \\t]*```$")
)

// finish leaves only the answer in Content and says whether it can be used. The
// tokens are counted before: thinking is paid for.
func (r *CompletionResponse) finish(name string, req CompletionRequest) error {
	whole := r.answerOnly(req.JSONMode)
	if err := ended(name, r.StopReason); err != nil {
		return err
	}
	if !whole && !r.Cut() {
		return fmt.Errorf("%w: %s: no clear end of the thinking", ErrInvalidResponse, name)
	}
	return nil
}

// answerOnly takes off the thinking before an answer and a code fence around it.
// SECURITY: false when it is not clear where the thinking ends. Finding text can
// hold the mark with a forged answer behind it, so nothing is guessed then.
func (r *CompletionResponse) answerOnly(jsonMode bool) bool {
	text := strings.TrimSpace(r.Content)
	start := thinkStart.FindString(text)
	// The mark that opens may be part of the server's template. An answer that
	// begins as JSON has no thinking before it, whatever it quotes.
	if start != "" || (jsonMode && !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "```")) {
		ends := thinkEnd.FindAllStringIndex(text, -1)
		switch {
		case len(ends) == 1:
			r.thought = r.thought || strings.TrimSpace(text[len(start):ends[0][0]]) != ""
			text = strings.TrimSpace(text[ends[0][1]:])
			r.Content = text
		case len(ends) > 1 || start != "":
			r.thought, r.Content = true, ""
			return false
		}
	}
	if m := codeFence.FindStringSubmatch(text); jsonMode && m != nil && json.Valid([]byte(m[1])) {
		r.Content = strings.TrimSpace(m[1])
	}
	return true
}

// thinkingIn notes thinking a server sent in a field of its own. It is counted
// and never read.
func (r *CompletionResponse) thinkingIn(fields ...json.RawMessage) {
	for _, f := range fields {
		if s := string(f); s != "" && s != "null" && s != `""` {
			r.thought = true
			r.thinking += len(s)
		}
	}
}

// alsoPaid adds the tokens of another call for the same question.
func (r *CompletionResponse) alsoPaid(o *CompletionResponse) {
	if o == nil {
		return
	}
	r.PromptTokens += o.PromptTokens
	r.CompletionTokens += o.CompletionTokens
	r.TotalTokens += o.TotalTokens
	r.CacheRead, r.CacheWritten = both(r.CacheRead, o.CacheRead), both(r.CacheWritten, o.CacheWritten)
	r.UsageEstimated = r.UsageEstimated || o.UsageEstimated
}

// timeAgain reports that a call which took this long can be made once more, with
// room for a longer answer.
func timeAgain(ctx context.Context, took time.Duration) bool {
	deadline, ok := ctx.Deadline()
	return !ok || time.Until(deadline) > 2*took
}
