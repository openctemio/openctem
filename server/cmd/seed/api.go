package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP uses HMAC-SHA1
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// APIError is a non-2xx answer.
type APIError struct {
	Method, Path string
	Status       int
	Body         string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s %s -> %d: %s", e.Method, e.Path, e.Status, Truncate(e.Body, 300))
}

// ErrorLog appends every unexpected non-2xx answer to errors.jsonl: these are
// the seed's findings (validation refusals, 5xx, contract mismatches).
type ErrorLog struct {
	mu   sync.Mutex
	path string
	N    int
}

// Record appends one entry. Secrets never reach it: request bodies are cut and
// fields whose name looks like a credential are masked.
func (l *ErrorLog) Record(step, method, path string, status int, body string, payload any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.N++
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	pb, _ := json.Marshal(maskSecrets(payload))
	line, _ := json.Marshal(map[string]any{
		"t": time.Now().UTC().Format(time.RFC3339), "step": step, kMethod: method, kPath: path,
		kStatus: status, kBody: Truncate(body, 800), "payload": Truncate(string(pb), 600),
	})
	_, _ = f.Write(append(line, '\n'))
}

func maskSecrets(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			if reSecretish.MatchString(strings.ToLower(k)) || strings.Contains(strings.ToLower(k), kCode) {
				out[k] = "***"
			} else {
				out[k] = maskSecrets(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = maskSecrets(e)
		}
		return out
	default:
		return v
	}
}

// Client is a small JSON API client.
type Client struct {
	Base    string
	HTTP    *http.Client
	Token   string
	Refresh string
	CSRF    string
	Admin   bool // console API: cookies are sent by hand (Secure cookies over loopback http)
	Log     *ErrorLog
	Step    string
	cookies map[string]string // every cookie the server set, Secure ones included
	// MaxWait caps one 429 back-off; 0 means 30 s. Retries429 caps the retries; 0 means 5.
	MaxWait    time.Duration
	Retries429 int
}

// NewClient returns a client for base.
func NewClient(base string, log *ErrorLog) *Client {
	// No cookie jar: tenant calls authenticate with the bearer token only (a
	// cookie would make the server ask for the CSRF pair); the console client
	// sends the cookies it was given by hand.
	return &Client{Base: base, HTTP: httpsec.InternalProbeClient(120 * time.Second), Log: log, cookies: map[string]string{}}
}

// Do sends one request; ok statuses are 2xx. expectFail suppresses the error log.
func (c *Client) Do(ctx context.Context, method, path string, body any, out any, expectFail bool, hdr map[string]string) error {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
	u := path
	if !strings.HasPrefix(path, "http") {
		u = c.Base + path
	}
	var resp *http.Response
	var data []byte
	for attempt := 0; attempt < 6; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "openctem-seedfull/1")
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
		if c.CSRF != "" {
			req.Header.Set("X-CSRF-Token", c.CSRF)
		}
		if c.Admin && len(c.cookies) > 0 {
			names := make([]string, 0, len(c.cookies))
			for k := range c.cookies {
				names = append(names, k)
			}
			sort.Strings(names)
			parts := make([]string, 0, len(names))
			for _, k := range names {
				parts = append(parts, k+"="+c.cookies[k])
			}
			req.Header.Set("Cookie", strings.Join(parts, "; "))
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err = c.HTTP.Do(req)
		if err != nil {
			return err
		}
		data, _ = io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		_ = resp.Body.Close()
		if c.cookies == nil {
			c.cookies = map[string]string{}
		}
		for _, ck := range resp.Cookies() {
			c.cookies[ck.Name] = ck.Value
		}
		retries, maxWait := c.Retries429, c.MaxWait
		if retries == 0 {
			retries = 5
		}
		if maxWait == 0 {
			maxWait = 30 * time.Second
		}
		if resp.StatusCode == http.StatusTooManyRequests && attempt < retries {
			wait, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
			if wait <= 0 {
				wait = 2 * (attempt + 1)
			}
			if d := time.Duration(wait) * time.Second; d <= maxWait {
				time.Sleep(d)
				continue
			}
		}
		break
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if !expectFail && c.Log != nil {
			var pv any
			_ = json.Unmarshal(raw, &pv)
			c.Log.Record(c.Step, method, path, resp.StatusCode, string(data), pv)
		}
		return &APIError{Method: method, Path: path, Status: resp.StatusCode, Body: string(data)}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%s %s: decode: %w", method, path, err)
		}
	}
	return nil
}

// M is a JSON object.
type M = map[string]any

// Post is Do(POST) into a generic map.
func (c *Client) Post(ctx context.Context, path string, body any) (M, error) {
	var out M
	err := c.Do(ctx, http.MethodPost, path, body, &out, false, nil)
	return out, err
}

// Get is Do(GET) into a generic value.
func (c *Client) Get(ctx context.Context, path string) (M, error) {
	var out M
	err := c.Do(ctx, http.MethodGet, path, nil, &out, false, nil)
	return out, err
}

// Creds is the credentials file (0600, never printed).
type Creds struct {
	Users  map[string]*Cred `json:"users"`
	Admins map[string]*Cred `json:"admins"`
	path   string
}

// Cred is one account.
type Cred struct {
	Password     string   `json:"password,omitempty"`
	TempPassword string   `json:"temp_password,omitempty"`
	TOTPSecret   string   `json:"totp_secret,omitempty"`
	Name         string   `json:"name,omitempty"`
	Recovery     []string `json:"recovery_codes,omitempty"`
	InviteToken  string   `json:"invite_token,omitempty"`
}

// LoadCreds reads dir/credentials.json.
func LoadCreds(dir string) (*Creds, error) {
	c := &Creds{Users: map[string]*Cred{}, Admins: map[string]*Cred{}, path: filepath.Join(dir, "credentials.json")}
	b, err := os.ReadFile(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, err
	}
	if c.Users == nil {
		c.Users = map[string]*Cred{}
	}
	if c.Admins == nil {
		c.Admins = map[string]*Cred{}
	}
	return c, nil
}

// Save writes the file with mode 0600.
func (c *Creds) Save() error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}

// GenPassword returns a random password every policy accepts.
func GenPassword() string {
	const alpha = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	var b strings.Builder
	for i := 0; i < 20; i++ {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(alpha))))
		b.WriteByte(alpha[n.Int64()])
	}
	return b.String() + "-7Q!"
}

var (
	totpMu   sync.Mutex
	totpLast = map[string]int64{}
	// TOTPStateFile keeps the last used window per secret across runs (0600),
	// so a run started right after another does not replay a code.
	TOTPStateFile string
)

// TOTP returns an RFC 6238 code; it waits for a fresh 30 s window when this
// secret already used the current one (the server refuses a replayed code).
func TOTP(secret string) (string, error) {
	totpMu.Lock()
	defer totpMu.Unlock()
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(secret)))[:16]
	if TOTPStateFile != "" {
		if b, err := os.ReadFile(TOTPStateFile); err == nil {
			_ = json.Unmarshal(b, &totpLast)
		}
	}
	step := time.Now().Unix() / 30
	if totpLast[key] >= step {
		time.Sleep(time.Duration(30-time.Now().Unix()%30)*time.Second + 500*time.Millisecond)
		step = time.Now().Unix() / 30
	}
	totpLast[key] = step
	if TOTPStateFile != "" {
		if b, err := json.Marshal(totpLast); err == nil {
			_ = os.WriteFile(TOTPStateFile, b, 0o600)
		}
	}
	return totpAt(secret, step)
}

func totpAt(secret string, step int64) (string, error) {
	s := strings.ToUpper(strings.ReplaceAll(secret, " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step)) //nolint:gosec // step is a positive unix time / 30
	h := hmac.New(sha1.New, key)
	_, _ = h.Write(msg[:])
	sum := h.Sum(nil)
	o := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[o:o+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", code), nil
}
