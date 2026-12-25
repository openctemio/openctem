// Package fakemodel stands in for a provider of the OpenAI chat style in tests
// and load runs. It can fail in the ways a real one does, and it counts what
// it was asked. See docs/specs/ai-check-set.md.
package fakemodel

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"
)

// Behavior is how the model answers.
type Behavior int

// Behaviors.
const (
	Answers    Behavior = iota
	Away                // 503
	Closes              // the connection ends without an answer
	RefusesKey          // 401
	NoQuota             // 429 with Retry-After
	Cuts                // half of the answer, ended by the token limit
	WebPage             // status 200 and a sign-in page
	HidesError          // status 200 and an error inside
)

// Model is an http.Handler. The zero value answers "{}" at once.
type Model struct {
	// Reply writes the answer; it may lie. nil: "{}".
	Reply func(system, user string) string
	// Key names a question; two calls with one key are the same question.
	// nil: the whole text.
	Key func(user string) string
	// Name is the model the answers name; empty: the one asked for.
	Name string
	// RetryAfter is what NoQuota names.
	RetryAfter time.Duration
	// NoUsage leaves the tokens out.
	NoUsage bool

	mu       sync.Mutex
	behavior Behavior
	delay    time.Duration
	left     int // answers until then starts; 0: never
	then     Behavior
	calls    int
	running  int
	most     int
	answered map[string]int
	order    []string
}

// Set changes the behavior from the next call on.
func (m *Model) Set(b Behavior) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.behavior, m.left = b, 0
}

// SetDelay makes every call wait first.
func (m *Model) SetDelay(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.delay = d
}

// After changes the behavior once n more questions were answered.
func (m *Model) After(n int, b Behavior) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.left, m.then = n, b
}

// Counts are what the model saw.
type Counts struct {
	Calls int
	// Answered are the different questions that got an answer.
	Answered int
	// Twice are the questions answered more than once.
	Twice []string
	// Most is the largest number of calls at one time.
	Most int
	// Order is the questions in the order they were answered.
	Order []string
}

// Counts returns the counts until now.
func (m *Model) Counts() Counts {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := Counts{Calls: m.calls, Answered: len(m.answered), Most: m.most, Order: slices.Clone(m.order)}
	for key, n := range m.answered {
		if n > 1 {
			c.Twice = append(c.Twice, key)
		}
	}
	slices.Sort(c.Twice)
	return c
}

const maxBody = 4 << 20

// ServeHTTP answers POST .../chat/completions.
func (m *Model) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Model    string `json:"model"`
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "the request cannot be read")
		return
	}
	system, user := "", ""
	for _, msg := range in.Messages {
		if msg.Role == "user" {
			user += msg.Content
		} else {
			system += msg.Content
		}
	}
	m.mu.Lock()
	m.calls++
	m.running++
	m.most = max(m.most, m.running)
	delay := m.delay
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.running--
		m.mu.Unlock()
	}()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}

	switch behavior := m.take(user); behavior {
	case Away:
		fail(w, http.StatusServiceUnavailable, "try later")
	case Closes:
		panic(http.ErrAbortHandler)
	case RefusesKey:
		fail(w, http.StatusUnauthorized, "the key is not valid")
	case NoQuota:
		w.Header().Set("Retry-After", fmt.Sprint(int(m.RetryAfter.Seconds())))
		fail(w, http.StatusTooManyRequests, "too many requests")
	case WebPage:
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>Please sign in</body></html>"))
	case HidesError:
		fail(w, http.StatusOK, "the model is overloaded")
	default:
		text, finish := "{}", "stop"
		if m.Reply != nil {
			text = m.Reply(system, user)
		}
		if behavior == Cuts {
			text, finish = text[:len(text)/2], "length"
		}
		name := m.Name
		if name == "" {
			name = in.Model
		}
		out := map[string]any{"id": "fake", "object": "chat.completion", "model": name, "choices": []any{map[string]any{
			"index": 0, "finish_reason": finish, "message": map[string]any{"role": "assistant", "content": text}}}}
		if !m.NoUsage {
			p, c := (len(system)+len(user))/4, len(text)/4
			out["usage"] = map[string]any{"prompt_tokens": p, "completion_tokens": c, "total_tokens": p + c}
		}
		reply(w, http.StatusOK, out)
	}
}

// take decides how this call ends and counts it when it gets an answer.
func (m *Model) take(user string) Behavior {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.behavior
	if b != Answers {
		return b
	}
	key := user
	if m.Key != nil {
		key = m.Key(user)
	}
	if m.answered == nil {
		m.answered = map[string]int{}
	}
	m.answered[key]++
	m.order = append(m.order, key)
	if m.left > 0 {
		if m.left--; m.left == 0 {
			m.behavior = m.then
		}
	}
	return b
}

func fail(w http.ResponseWriter, status int, text string) {
	reply(w, status, map[string]any{"error": map[string]any{"message": text, "type": "error"}})
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
