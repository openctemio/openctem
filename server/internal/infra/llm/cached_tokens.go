package llm

import "encoding/json"

// maxCount is more than any prompt has; a larger number is a mistake.
const maxCount = 1_000_000_000

// count is a number of tokens a server may report. Anything that is not one is
// unknown (nil) and never makes the answer unreadable.
type count struct{ n *int }

func (c *count) UnmarshalJSON(b []byte) error {
	var n *int
	if json.Unmarshal(b, &n) == nil && n != nil && *n >= 0 && *n <= maxCount {
		c.n = n
	}
	return nil
}

func (c count) orZero() int {
	if c.n == nil {
		return 0
	}
	return *c.n
}

// inputDetails are the parts of the input in the two OpenAI formats. Both are
// inside the whole input.
type inputDetails struct{ read, written count }

func (d *inputDetails) UnmarshalJSON(b []byte) error {
	var in struct {
		Read    count `json:"cached_tokens"`
		Written count `json:"cache_write_tokens"`
	}
	if json.Unmarshal(b, &in) == nil {
		d.read, d.written = in.Read, in.Written
	}
	return nil
}

// cached notes the parts of PromptTokens, which must be the whole input already.
// Parts that do not fit into it are unknown.
func (r *CompletionResponse) cached(read, written count) {
	for _, c := range []*count{&read, &written} {
		if c.orZero() > r.PromptTokens {
			c.n = nil
		}
	}
	if read.orZero()+written.orZero() > r.PromptTokens {
		return
	}
	r.CacheRead, r.CacheWritten = read.n, written.n
}

// both is the sum of a part over two calls, unknown when one of them is.
func both(a, b *int) *int {
	if a == nil || b == nil {
		return nil
	}
	sum := *a + *b
	return &sum
}
