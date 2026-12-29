package totp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
)

// setupTokenLabel separates the setup token from every other use of a secret
// as a key (codes are HMAC-SHA1 over a time step).
const setupTokenLabel = "openctem authenticator setup v1"

// SetupToken derives from a secret the value that proves "this browser was
// already shown this secret". Whoever starts an authenticator setup again with
// it may be shown the same secret: only a holder of the secret can have the
// token, so that tells them nothing new. It does not give the secret away
// (160 random bits), and is worth nothing once that secret is no longer
// pending. Design: docs/specs/authenticator-setup-keeps-its-code.md.
func SetupToken(secret string) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(setupTokenLabel))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// VerifySetupToken reports whether token is the setup token of secret, in
// constant time. An empty token never matches.
func VerifySetupToken(secret, token string) bool {
	if token == "" {
		return false
	}
	want, err := SetupToken(secret)
	if err != nil {
		return false
	}
	return hmac.Equal([]byte(want), []byte(token))
}
