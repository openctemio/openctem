package fakemodel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

type answer struct {
	status int
	header http.Header
	body   string
	err    error
}

func (a answer) text(t *testing.T) (content, finish string) {
	t.Helper()
	var out struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal([]byte(a.body), &out); err != nil || len(out.Choices) != 1 {
		t.Fatalf("no answer in %q: %v", a.body, err)
	}
	return out.Choices[0].Message.Content, out.Choices[0].FinishReason
}

func start(t *testing.T, m *Model) func(question string) answer {
	t.Helper()
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	return func(question string) answer {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v1/chat/completions",
			strings.NewReader(`{"model":"m1","messages":[{"role":"system","content":"s"},{"role":"user","content":"`+question+`"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			return answer{err: err}
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		return answer{resp.StatusCode, resp.Header, string(body), err}
	}
}

// Scenario 6.
func TestModel_Behaviors(t *testing.T) {
	m := &Model{Reply: func(string, string) string { return `{"verdict":"real"}` }, RetryAfter: 30 * time.Second}
	ask := start(t, m)
	if got, finish := ask("a").text(t); got != `{"verdict":"real"}` || finish != "stop" {
		t.Errorf("answer %q, %q", got, finish)
	}
	for b, want := range map[Behavior]int{Away: 503, RefusesKey: 401, NoQuota: 429, WebPage: 200, HidesError: 200} {
		m.Set(b)
		if got := ask("b"); got.status != want || strings.Contains(got.body, "verdict") {
			t.Errorf("behavior %d: %d %s", b, got.status, got.body)
		} else if b == NoQuota && got.header.Get("Retry-After") != "30" {
			t.Errorf("Retry-After %q", got.header.Get("Retry-After"))
		}
	}
	m.Set(Closes)
	if got := ask("b"); got.err == nil {
		t.Errorf("the connection did not end: %+v", got)
	}
	m.Set(Cuts)
	if got, finish := ask("b").text(t); finish != "length" || got != `{"verdict` {
		t.Errorf("cut answer %q, %q", got, finish)
	}
	if c := m.Counts(); c.Answered != 1 || c.Calls != 8 || len(c.Twice) != 0 {
		t.Errorf("only whole answers count: %+v", c)
	}
	m.Set(Answers)
	m.SetDelay(time.Second)
	if got := ask("slow"); got.err == nil {
		t.Error("a slow answer came in time")
	}
}

func TestModel_ChangesAfterAndCountsTwice(t *testing.T) {
	m := &Model{Key: func(user string) string { return user[:1] }}
	ask := start(t, m)
	m.After(3, Away)
	for _, q := range []string{"a1", "b1", "a2"} {
		if got := ask(q); got.status != http.StatusOK {
			t.Fatalf("%s: %d", q, got.status)
		}
	}
	if got := ask("c1"); got.status != http.StatusServiceUnavailable {
		t.Errorf("after three answers: %d", got.status)
	}
	m.Set(Answers)
	ask("c1")
	ask("d1")
	c := m.Counts()
	if c.Answered != 4 || !slices.Equal(c.Twice, []string{"a"}) || !slices.Equal(c.Order, []string{"a", "b", "a", "c", "d"}) || c.Most != 1 {
		t.Errorf("%+v", c)
	}
}
