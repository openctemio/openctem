// Package password provides secure password hashing and validation.
package password

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/unicode/norm"
)

// Errors for password operations.
var (
	ErrPasswordTooShort    = errors.New("password is too short")
	ErrPasswordTooLong     = errors.New("password is too long")
	ErrPasswordNoUppercase = errors.New("password must contain at least one uppercase letter")
	ErrPasswordNoLowercase = errors.New("password must contain at least one lowercase letter")
	ErrPasswordNoNumber    = errors.New("password must contain at least one number")
	ErrPasswordNoSpecial   = errors.New("password must contain at least one special character")
	ErrPasswordMismatch    = errors.New("password does not match")
	ErrInvalidHash         = errors.New("invalid password hash")
)

// MaxBytes is the longest password, in UTF-8 bytes, that bcrypt hashes: it
// refuses longer input. A character outside ASCII takes 2 to 4 bytes.
const MaxBytes = 72

// DefaultCost is the default bcrypt cost factor.
// This provides a good balance between security and performance.
const DefaultCost = 12

// Policy defines password requirements.
type Policy struct {
	MinLength      int
	RequireUpper   bool
	RequireLower   bool
	RequireNumber  bool
	RequireSpecial bool
}

// MinLengthDefault is the default minimum password length.
const MinLengthDefault = 12

// DefaultPolicy returns a sensible default password policy.
func DefaultPolicy() Policy {
	return Policy{
		MinLength:      MinLengthDefault,
		RequireUpper:   true,
		RequireLower:   true,
		RequireNumber:  true,
		RequireSpecial: false,
	}
}

// Hasher provides password hashing and verification operations.
type Hasher struct {
	cost   int
	policy Policy
	// onRun is told of every bcrypt run (OnRun).
	onRun func()
}

// Option configures the Hasher.
type Option func(*Hasher)

// WithCost sets the bcrypt cost factor.
func WithCost(cost int) Option {
	return func(h *Hasher) {
		if cost >= bcrypt.MinCost && cost <= bcrypt.MaxCost {
			h.cost = cost
		}
	}
}

// WithPolicy sets the password policy.
func WithPolicy(policy Policy) Option {
	return func(h *Hasher) {
		h.policy = policy
	}
}

// OnRun calls f before every bcrypt run, of Hash and of Verify alike. Tests use
// it to compare the work of two paths without a clock.
func OnRun(f func()) Option {
	return func(h *Hasher) { h.onRun = f }
}

func (h *Hasher) ran() {
	if h.onRun != nil {
		h.onRun()
	}
}

// New creates a new password hasher with the given options.
func New(opts ...Option) *Hasher {
	h := &Hasher{
		cost:   DefaultCost,
		policy: DefaultPolicy(),
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

// stored is the form a password is stored in: Unicode NFC, so the same letters
// typed on two devices are the same password (RFC 8265). Every rule about a
// password (length, bytes, common list) looks at this form.
func stored(password string) string { return norm.NFC.String(password) }

// compareHash is bcrypt's comparison; tests count its calls.
var compareHash = bcrypt.CompareHashAndPassword

// Hash hashes a password using bcrypt.
func (h *Hasher) Hash(password string) (string, error) {
	h.ran()
	bytes, err := bcrypt.GenerateFromPassword([]byte(stored(password)), h.cost)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

// Verify checks if a password matches a hash. It is compared as typed, which
// is how older hashes were made, and when its stored form differs, also in
// that form. How many comparisons run depends only on what was typed, never on
// whether the first one matched.
func (h *Hasher) Verify(password, hash string) error {
	h.ran()
	err := compareHash([]byte(hash), []byte(password))
	if s := stored(password); s != password {
		h.ran()
		second := compareHash([]byte(hash), []byte(s))
		if err != nil {
			err = second
		}
	}
	if err != nil {
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return ErrPasswordMismatch
		}
		return ErrInvalidHash
	}
	return nil
}

// Validate checks if a password meets the policy requirements.
func (h *Hasher) Validate(password string) error {
	return ValidateWithPolicy(password, h.policy)
}

// ValidateWithPolicy validates a password against a specific policy.
func ValidateWithPolicy(password string, policy Policy) error {
	password = stored(password)
	// The minimum counts characters (what the user typed), the maximum
	// counts bytes (what bcrypt reads).
	if utf8.RuneCountInString(password) < policy.MinLength {
		return ErrPasswordTooShort
	}
	// Refused here, by every caller's validation step, rather than by the
	// hash call: a password bcrypt cannot hash used to fail as a server error
	// after the account lookup, which told an existing email (no hash needed)
	// from a new one at registration.
	if len(password) > MaxBytes {
		return ErrPasswordTooLong
	}

	var hasUpper, hasLower, hasNumber, hasSpecial bool

	for _, char := range password {
		switch {
		case unicode.IsUpper(char):
			hasUpper = true
		case unicode.IsLower(char):
			hasLower = true
		case unicode.IsNumber(char):
			hasNumber = true
		case unicode.IsPunct(char) || unicode.IsSymbol(char):
			hasSpecial = true
		}
	}

	if policy.RequireUpper && !hasUpper {
		return ErrPasswordNoUppercase
	}
	if policy.RequireLower && !hasLower {
		return ErrPasswordNoLowercase
	}
	if policy.RequireNumber && !hasNumber {
		return ErrPasswordNoNumber
	}
	if policy.RequireSpecial && !hasSpecial {
		return ErrPasswordNoSpecial
	}
	// Always on: a password from a breached-password list is refused,
	// whatever the composition rules say.
	if IsCommon(password) {
		return ErrPasswordCommon
	}

	return nil
}

// GenerateSecureToken generates a cryptographically secure random token.
// The token is URL-safe base64 without padding: a trailing "=" is cut from
// links by some mail clients and chat tools. Tokens are verified by hashing
// the string as given, so tokens issued earlier with padding still verify.
func GenerateSecureToken(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
}

// GenerateResetToken generates a password reset token.
// Returns a 32-byte (256-bit) secure random token.
func GenerateResetToken() (string, error) {
	return GenerateSecureToken(32)
}

// GenerateVerificationToken generates an email verification token.
// Returns a 32-byte (256-bit) secure random token.
func GenerateVerificationToken() (string, error) {
	return GenerateSecureToken(32)
}

// NeedsRehash checks if a hash needs to be updated due to cost changes.
func (h *Hasher) NeedsRehash(hash string) bool {
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil {
		return true
	}
	return cost != h.cost
}
