package middleware_test

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// heldBody is a request body that does not arrive until release is closed.
type heldBody struct {
	reading *atomic.Int32
	release chan struct{}
	once    sync.Once
}

func (b *heldBody) Read([]byte) (int, error) {
	b.once.Do(func() { b.reading.Add(1) })
	<-b.release
	return 0, io.EOF
}

// Over the address budget, only so many bodies are read at once; the rest are
// answered at once, and other addresses are not affected.
func TestCIExchange_SlowOverBudgetBodiesAreBounded(t *testing.T) {
	h := newBusyExchange(t, middleware.CIExchangeRateLimitConfig{
		PerIdentityPerMin: 1, PerIPPerMin: 1, Precheck: fakePrecheck(nil),
	}, newFakeStore())
	var reading, refused atomic.Int32
	release := make(chan struct{})
	var wg sync.WaitGroup
	flood := func(ip string, n int) {
		serve(h, signInReq(ip, tenantA, gitlabIss, "bad")) // uses up the budget
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := exchangeRaw(ip, "")
				r.Body = io.NopCloser(&heldBody{reading: &reading, release: release})
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code == http.StatusTooManyRequests && w.Header().Get("Retry-After") != "" {
					refused.Add(1)
				}
			}()
		}
	}
	// Every request ends up either held in its read or answered.
	settled := func(sent int32) {
		for deadline := time.Now().Add(10 * time.Second); reading.Load()+refused.Load() < sent && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
	}
	flood("198.51.100.40", 300)
	settled(300)
	if n := reading.Load(); n != 150 {
		t.Errorf("one address: %d bodies read at once, want 150", n)
	}
	flood("198.51.100.41", 300)
	settled(600)
	if n := reading.Load(); n != 200 {
		t.Errorf("server: %d bodies read at once, want 200", n)
	}
	if n := refused.Load(); n != 400 {
		t.Errorf("answered at once: %d, want 400", n)
	}
	if code := serve(h, signInReq("198.51.100.42", tenantB, gitlabIss, "good")); code != http.StatusCreated {
		t.Errorf("valid sign-in from another address: got %d, want 201", code)
	}
	close(release)
	wg.Wait()
}

// Over the address budget, a body that does not arrive is cut off, through the
// server's request timeout writer; a complete one leaves no deadline behind.
func TestCIExchange_SlowOverBudgetBodyHasADeadline(t *testing.T) {
	l := middleware.NewCIExchangeRateLimiter(middleware.CIExchangeRateLimitConfig{
		PerIdentityPerMin: 1, PerIPPerMin: 1, Precheck: fakePrecheck(nil), BodyReadTimeout: 300 * time.Millisecond,
	}, nil, nil)
	t.Cleanup(l.Stop)
	var canceled atomic.Bool
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), `.good"`) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.Contains(string(b), tenantB) {
			time.Sleep(600 * time.Millisecond) // longer than the read deadline
			canceled.Store(r.Context().Err() != nil)
		}
		w.WriteHeader(http.StatusCreated)
	})
	chain := middleware.TimeoutWithStreams(30*time.Second, func(*http.Request) time.Duration { return 0 }, logger.NewNop())
	srv := httptest.NewServer(chain(l.Middleware()(next)))
	t.Cleanup(srv.Close)

	post := func(tenant, sig string) int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/v1/ci/oidc/exchange",
			strings.NewReader(`{"tenant_id":"`+tenant+`","id_token":"`+signedToken(gitlabIss, sig)+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	if code := post(tenantA, "bad"); code != http.StatusUnauthorized {
		t.Fatalf("first: %d", code)
	}

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, "POST /api/v1/ci/oidc/exchange HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n{\"tenant"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer to a body that does not arrive: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" {
		t.Fatalf("got %d (Retry-After %q), want 429", res.StatusCode, res.Header.Get("Retry-After"))
	}

	if code := post(tenantB, "good"); code != http.StatusCreated {
		t.Fatalf("complete over-budget sign-in: got %d, want 201", code)
	}
	if canceled.Load() {
		t.Fatal("the read deadline stayed and canceled the handler's request")
	}
}

// A read deadline that expires cancels the request's context. The answer is
// still the handler's, not the request timeout's.
func TestTimeout_BodyReadDeadlineKeepsTheHandlersAnswer(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Error(err)
		}
		_, _ = io.ReadAll(r.Body)
		time.Sleep(200 * time.Millisecond) // the handler answers a little later
		w.WriteHeader(http.StatusTooManyRequests)
	})
	srv := httptest.NewServer(middleware.TimeoutWithStreams(30*time.Second,
		func(*http.Request) time.Duration { return 0 }, logger.NewNop())(next))
	t.Cleanup(srv.Close)

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("got %d, want 429", res.StatusCode)
	}
}

// lateBody arrives whole, after a delay.
type lateBody struct {
	after time.Duration
	r     io.Reader
	once  sync.Once
}

func (b *lateBody) Read(p []byte) (int, error) {
	b.once.Do(func() { time.Sleep(b.after) })
	return b.r.Read(p)
}

// A sign-in refused by the identity budget keeps its address slot when its
// body was slow to arrive.
func TestCIExchange_SlowRefusedBodyStaysCountedOnTheAddress(t *testing.T) {
	const ip = "198.51.100.43"
	for name, backend := range busyStores() {
		t.Run(name, func(t *testing.T) {
			h := newBusyExchange(t, middleware.CIExchangeRateLimitConfig{PerIdentityPerMin: 1, PerIPPerMin: 3}, backend)
			serve(h, signInReq(ip, tenantA, gitlabIss, "bad")) // address 1
			slow := signInReq(ip, tenantA, gitlabIss, "bad")   // address 2, identity refused
			slow.Body = io.NopCloser(&lateBody{after: 1200 * time.Millisecond, r: slow.Body})
			if code := serve(h, slow); code != http.StatusTooManyRequests {
				t.Fatalf("slow sign-in over the identity budget: got %d, want 429", code)
			}
			if code := serve(h, signInReq(ip, tenantB, gitlabIss, "bad")); code != http.StatusUnauthorized {
				t.Fatalf("third slot: got %d, want 401", code)
			}
			if code := serve(h, signInReq(ip, tenantB, githubIss, "bad")); code != http.StatusTooManyRequests {
				t.Fatalf("the slow sign-in's slot was given back: got %d, want 429", code)
			}
		})
	}
}
