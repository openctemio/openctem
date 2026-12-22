// Package signer is the API's client of the job signer (cmd/signer) on its
// Unix socket. Design: docs/rfcs/RFC-040-platform-sensor-mutual-distrust.md
// §5.6; wire format: docs/architecture/job-signing.md.
package signer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/command"
	"github.com/openctemio/openctem/server/pkg/jobsign"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// Paths of the signer API (internal/signer).
const (
	signPath   = "/v1/jobs/sign"
	keysPath   = "/v1/keys"
	keysetPath = "/v1/keyset"
)

// DefaultTimeout bounds one call to the signer.
const DefaultTimeout = 2 * time.Second

// maxEnvelopeBytes bounds a signer answer: a statement is at most 1 MiB,
// its envelope base64 of it plus a signature.
const maxEnvelopeBytes = 2 << 20

// keysTTL is how long the key list and the key set are cached; keysRetry
// how often a failed fetch is retried.
const (
	keysTTL   = 5 * time.Minute
	keysRetry = 30 * time.Second
)

// Client calls the signer over its Unix socket.
type Client struct {
	http    *http.Client
	timeout time.Duration

	mu        sync.Mutex
	keys      []jobsign.PublicKey
	keyset    json.RawMessage
	keysAt    time.Time
	keysTried time.Time
	fetching  bool
	now       func() time.Time
	baseURL   string
}

// NewClient returns a client of the signer listening on socket.
func NewClient(socket string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     60 * time.Second,
	}
	return &Client{http: &http.Client{Transport: tr}, timeout: timeout, now: time.Now, baseURL: "http://signer"}
}

var _ command.JobSigner = (*Client)(nil)

// signRefusalStatuses are the statuses the signer's sign handler answers for
// one statement it refuses (internal/signer/service.go handleSign, Sign):
// 400 (malformed or against the shape rules), 403 (outside the ledger), 413
// (too large) and 429 (a rate ceiling). Each of them is about the statement.
// Any other status is not an answer about this statement.
func signRefusalStatus(status int) bool {
	switch status {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusRequestEntityTooLarge, http.StatusTooManyRequests:
		return true
	}
	return false
}

// down is the signer not answering usefully: no connection, a timeout, a
// 5xx, a status or body no statement can cause, an unusable envelope. It
// wraps command.ErrSignerDown, the one error that holds claims.
func down(format string, args ...any) error {
	return fmt.Errorf("job signer: %s: %w", fmt.Sprintf(format, args...), command.ErrSignerDown)
}

// SignJob sends st and returns the envelope. A refusal of the statement
// (400, 403, 413, 429 with the signer's refusal body) wraps
// command.ErrJobRefused. The signer not answering wraps command.ErrSignerDown;
// no other error does, so nothing else opens the breaker.
func (c *Client) SignJob(ctx context.Context, st jobsign.Statement) (json.RawMessage, error) {
	body, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+signPath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		if parent.Err() != nil {
			// The caller gave up (a sensor hung up): not the signer's fault.
			return nil, fmt.Errorf("job signer: %w", err)
		}
		return nil, down("%v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxEnvelopeBytes+1))
	if err != nil {
		if parent.Err() != nil {
			return nil, fmt.Errorf("job signer: %w", err)
		}
		return nil, down("%v", err)
	}
	if resp.StatusCode != http.StatusOK {
		if signRefusalStatus(resp.StatusCode) {
			// The refusal body is the signer's: {"error":"refused",...}.
			var r jobsign.Refusal
			if json.Unmarshal(raw, &r) == nil && r.Error == "refused" {
				if rf := refusalOf(resp.StatusCode, raw); rf != nil {
					return nil, fmt.Errorf("%w: %w", command.ErrJobRefused, rf)
				}
			}
		}
		return nil, down("status %d", resp.StatusCode)
	}
	if len(raw) > maxEnvelopeBytes {
		return nil, down("answer too large")
	}
	// Only a well-formed envelope of the right type is passed on.
	var env struct {
		PayloadType string            `json:"payloadType"`
		Payload     []byte            `json:"payload"`
		Signatures  []json.RawMessage `json:"signatures"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.PayloadType != jobsign.PayloadType ||
		len(env.Payload) == 0 || len(env.Signatures) == 0 {
		return nil, down("malformed envelope")
	}
	return json.RawMessage(bytes.TrimSpace(raw)), nil
}

// Keys is the signer's key list, cached for keysTTL. A fetch is tried at
// most every keysRetry and never under the lock, so a signer that is down
// does not hold up hellos; on a failed refresh the last list is kept (nil
// when it was never fetched).
func (c *Client) Keys(ctx context.Context) []jobsign.PublicKey {
	keys, _ := c.snapshot(ctx, true)
	return keys
}

// KeySetVersion is a short digest of the cached key set ("" when the
// signer serves none), for the doorbell's config_version: a sensor
// re-reads hello when it changes. It never waits for the signer: a stale
// cache is refreshed in the background.
func (c *Client) KeySetVersion() string {
	_, ks := c.snapshot(context.Background(), false)
	if len(ks) == 0 {
		return ""
	}
	sum := sha256.Sum256(ks)
	return hex.EncodeToString(sum[:8])
}

// snapshot returns the cached keys and key set, refreshing them when stale:
// in line when wait, else in the background.
func (c *Client) snapshot(ctx context.Context, wait bool) ([]jobsign.PublicKey, json.RawMessage) {
	c.mu.Lock()
	now := c.now()
	keys, ks := c.keys, c.keyset
	if c.fetching || (c.keys != nil && now.Sub(c.keysAt) < keysTTL) || now.Sub(c.keysTried) < keysRetry {
		c.mu.Unlock()
		return keys, ks
	}
	c.keysTried, c.fetching = now, true
	c.mu.Unlock()

	if !wait {
		go c.refresh(context.WithoutCancel(ctx), now)
		return keys, ks
	}
	c.refresh(ctx, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keys, c.keyset
}

// refresh fetches the key list and the key set. A key set the signer does
// not serve (404) clears the cached one; any other failure keeps it.
func (c *Client) refresh(ctx context.Context, at time.Time) {
	keys, err := c.fetchKeys(ctx)
	ks, ksErr := c.fetchKeySet(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fetching = false
	if err == nil {
		c.keys, c.keysAt = keys, at
	}
	if ksErr == nil {
		c.keyset = ks
	}
}

// fetchKeySet returns the signer's key set envelope, nil when it serves
// none. Only an envelope signed by the root it names is passed on; the
// sensor checks the root against its pin, the version and the expiry.
func (c *Client) fetchKeySet(ctx context.Context) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+keysetPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("job signer key set: status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, jobsign.MaxKeySetBytes+1))
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimSpace(raw)
	if _, _, err := jobsign.ParseKeySet(raw); err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

func (c *Client) fetchKeys(ctx context.Context) ([]jobsign.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+keysPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("job signer keys: status %d", resp.StatusCode)
	}
	var kr jobsign.KeysResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&kr); err != nil {
		return nil, err
	}
	out := make([]jobsign.PublicKey, 0, len(kr.Keys))
	for _, k := range kr.Keys {
		if _, err := k.Decode(); err == nil { // the id must match the key
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("job signer keys: none valid")
	}
	return out, nil
}

// RootKeyID is the id of the offline root that signs the key set the signer
// serves ("" without a key set, or one that does not parse). The console's
// install snippets show it so a sensor pins the root out of band
// (SENSOR_JOB_SIGNING_ROOT) instead of trusting the platform at pairing.
func (c *Client) RootKeyID(ctx context.Context) string {
	_, raw := c.snapshot(ctx, true)
	if len(raw) == 0 {
		return ""
	}
	ks, _, err := jobsign.ParseKeySet(raw)
	if err != nil {
		return ""
	}
	return ks.RootKeyID
}

// KeySet is the parsed key set the signer serves (nil without one, or one
// that does not parse): its root id, issue and expiry dates, for the
// console's key inventory.
func (c *Client) KeySet(ctx context.Context) *jobsign.KeySet {
	_, raw := c.snapshot(ctx, true)
	if len(raw) == 0 {
		return nil
	}
	ks, _, err := jobsign.ParseKeySet(raw)
	if err != nil {
		return nil
	}
	return ks
}

// Hello is the hello's signed_jobs block.
func (c *Client) Hello(ctx context.Context) *protov2.SignedJobs {
	keys, ks := c.snapshot(ctx, true)
	out := &protov2.SignedJobs{PayloadType: jobsign.PayloadType, Keys: []protov2.SignedJobKey{}, KeySet: ks}
	for _, k := range keys {
		out.Keys = append(out.Keys, protov2.SignedJobKey{KeyID: k.KeyID, Algorithm: k.Algorithm, PublicKey: k.PublicKey})
	}
	return out
}
