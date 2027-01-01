package middleware

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

// A client that reads only the body still learns how long to wait.
func TestWriteRateLimited_BodySaysHowLongToWait(t *testing.T) {
	for wait, want := range map[time.Duration]int{0: 1, 1500 * time.Millisecond: 2} {
		w := httptest.NewRecorder()
		writeRateLimited(w, rateDecision{retryAfter: wait}, "Rate limit exceeded")
		var body struct {
			Details struct {
				RetryAfterSeconds int `json:"retry_after_seconds"`
			} `json:"details"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Details.RetryAfterSeconds != want {
			t.Errorf("wait %s: body %s, %v", wait, w.Body.String(), err)
		}
	}
}
