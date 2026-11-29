package sensorsig

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestVerifyingBody(t *testing.T) {
	body := bytes.Repeat([]byte("x"), 100_000)
	got, err := io.ReadAll(VerifyingBody(ContentDigest(body), io.NopCloser(bytes.NewReader(body))))
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("matching body: %v (%d bytes)", err, len(got))
	}

	other := bytes.Clone(body)
	other[0] = 'y'
	if _, err := io.ReadAll(VerifyingBody(ContentDigest(body), io.NopCloser(bytes.NewReader(other)))); !errors.Is(err, ErrBodyDigest) {
		t.Fatalf("changed body: %v", err)
	}
	if _, err := io.ReadAll(VerifyingBody(ContentDigest(body), io.NopCloser(bytes.NewReader(body[:10])))); !errors.Is(err, ErrBodyDigest) {
		t.Fatalf("truncated body: %v", err)
	}
	if _, err := io.ReadAll(VerifyingBody("", io.NopCloser(bytes.NewReader([]byte("a"))))); !errors.Is(err, ErrBodyDigest) {
		t.Fatalf("bytes without a digest: %v", err)
	}
	if got, err := io.ReadAll(VerifyingBody("", io.NopCloser(bytes.NewReader(nil)))); err != nil || len(got) != 0 {
		t.Fatalf("empty body without a digest: %v", err)
	}
	// The error sticks.
	v := VerifyingBody(ContentDigest(body), io.NopCloser(bytes.NewReader(other)))
	_, _ = io.ReadAll(v)
	if _, err := v.Read(make([]byte, 1)); !errors.Is(err, ErrBodyDigest) {
		t.Fatalf("second read after a mismatch: %v", err)
	}
}

func TestWellFormedDigest(t *testing.T) {
	if !WellFormedDigest(ContentDigest([]byte("a"))) {
		t.Fatal("ContentDigest output refused")
	}
	for _, h := range []string{"", "sha-256=:abc:", "sha-512=:" + ContentDigest(nil)[9:], "sha-256=" + strings.Trim(ContentDigest(nil)[8:], ":")} {
		if WellFormedDigest(h) {
			t.Fatalf("accepted %q", h)
		}
	}
}
