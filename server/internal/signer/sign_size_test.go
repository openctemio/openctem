package signer

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/jobsign"
)

// A statement over the size limit once written is refused with a 413 and a
// reason, never a 500 or an answer a client has to treat as the signer being
// down. The signer signs, and answers with, no more than its client accepts.
func TestSign_StatementOverTheLimitIsRefused(t *testing.T) {
	s := newService(t, t.TempDir(), newKey(t), nil)
	targets := make([]string, 400)
	for i := range targets {
		targets[i] = strings.Repeat("&", 1000)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // the request is small: the ampersands go out as one byte
	if err := enc.Encode(map[string]any{
		"kind": jobsign.Kind, "tenant_id": tTenant, "sensor_id": tSensor, "command_id": tCommand,
		"command_type": "scan", "tool": "nuclei", "payload_sha256": jobsign.PayloadDigest([]byte(`{"a":1}`)),
		"targets": targets, "lease_epoch": 2,
		"issued_at": tNow.Format("2006-01-02T15:04:05Z07:00"), "expires_at": tNow.Add(3600e9).Format("2006-01-02T15:04:05Z07:00"),
	}); err != nil {
		t.Fatal(err)
	}
	if buf.Len() >= jobsign.MaxStatementBytes {
		t.Fatalf("test statement is %d bytes: not under the request limit", buf.Len())
	}
	env, ref := s.Sign(buf.Bytes())
	if ref == nil {
		t.Fatalf("signed a statement of %d bytes over the limit once written (envelope %d bytes)", buf.Len(), len(env))
	}
	if ref.status != http.StatusRequestEntityTooLarge || ref.reason != ReasonBodyTooLarge {
		t.Fatalf("refusal %d %s, want 413 %s", ref.status, ref.reason, ReasonBodyTooLarge)
	}
}
