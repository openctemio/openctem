package aitriage

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/llm"
)

// A provider timeout is transient (retried), never reported as a used-up
// provider quota: the timeout texts contain "exceeded" too.
func TestCategorizeError_TimeoutIsNotQuota(t *testing.T) {
	for name, err := range map[string]error{
		"deadline":       fmt.Errorf("request failed after retries: %w", context.DeadlineExceeded),
		"client timeout": errors.New(`Post "https://api.example.test/v1": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`),
	} {
		got := categorizeError(err)
		if got != FailTimeout {
			t.Errorf("%s: %q, want %q", name, got, FailTimeout)
		}
		if !transientFailures[got] {
			t.Errorf("%s: %q is not retried", name, got)
		}
	}
	// The class of the client goes before the words: a gateway's text can say
	// anything.
	for want, err := range map[string]error{
		FailAuth: llm.ErrAuthFailed, FailAccessDenied: llm.ErrAccessDenied, FailQuota: llm.ErrQuota, FailWrongAddress: llm.ErrWrongAddress,
		FailNotAnAIAnswer: llm.ErrNotAnAIAnswer, FailInputTooLarge: llm.ErrInputTooLarge, FailCertificate: llm.ErrCertificate,
		FailNotSupported: llm.ErrNotSupported, FailModelNotAvailable: llm.ErrModelNotAvailable, FailContentBlocked: llm.ErrRefused,
	} {
		got := categorizeError(fmt.Errorf("%w: rate limit 429 timeout unauthorized", err))
		if got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
		if transientFailures[got] {
			t.Errorf("%q is asked again although only a person can change it", got)
		}
	}
	if got := categorizeError(errors.New("insufficient_quota: you exceeded your current quota")); got != FailQuota {
		t.Errorf("quota: %q, want %q", got, FailQuota)
	}
}
