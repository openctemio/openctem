package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A known browser holds a cookie this server signed after a completed sign-in.
// It signs nobody in and skips no step: it only says which count a try goes
// into. One entry per account: nonce, issue time, and a MAC that binds both to
// the account, which the cookie does not name.
const (
	// KnownBrowserAge is how long the cookie counts.
	KnownBrowserAge = 180 * 24 * time.Hour
	// KnownBrowserAccounts bounds the accounts one browser is remembered for.
	KnownBrowserAccounts = 5

	browserTokenVersion = "v1."
	browserNonceLen     = 16
	browserBodyLen      = browserNonceLen + 8
	browserEntryLen     = browserBodyLen + sha256.Size
)

// signInKey derives the key of this purpose from the session key.
func signInKey(secret string) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("openctem sign-in places v1"))
	return m.Sum(nil)
}

func (s *AuthService) signInMAC(purpose string, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, s.signInKey)
	m.Write([]byte(purpose))
	for _, p := range parts {
		m.Write([]byte{0})
		m.Write(p)
	}
	return m.Sum(nil)
}

// browserEntries splits a cookie value; anything malformed counts as none.
func browserEntries(token string) [][]byte {
	rest, ok := strings.CutPrefix(token, browserTokenVersion)
	if !ok || len(rest) > base64.RawURLEncoding.EncodedLen(KnownBrowserAccounts*browserEntryLen) {
		return nil
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(rest)
	if err != nil || len(raw)%browserEntryLen != 0 {
		return nil
	}
	out := make([][]byte, 0, KnownBrowserAccounts)
	for ; len(raw) > 0; raw = raw[browserEntryLen:] {
		out = append(out, raw[:browserEntryLen])
	}
	return out
}

func (s *AuthService) entryIsFor(e []byte, id shared.ID) bool {
	return hmac.Equal(e[browserBodyLen:], s.signInMAC("browser", []byte(id.String()), e[:browserBodyLen]))
}

// knownBrowser returns the nonce of the entry for id that still counts.
func (s *AuthService) knownBrowser(token string, id shared.ID, changed *time.Time) []byte {
	var nonce []byte
	for _, e := range browserEntries(token) {
		if !s.entryIsFor(e, id) {
			continue
		}
		issued := time.UnixMicro(int64(binary.BigEndian.Uint64(e[browserNonceLen:browserBodyLen]))) //nolint:gosec // signed by this server
		if time.Since(issued) <= KnownBrowserAge && (changed == nil || !issued.Before(*changed)) {
			nonce = e[:browserNonceLen]
		}
	}
	return nonce
}

// browserToken is the cookie value after id completed a sign-in: its entry
// renewed, the other accounts' kept, the oldest dropped past the bound.
func (s *AuthService) browserToken(old string, id shared.ID) string {
	return s.browserTokenAt(old, id, time.Now())
}

// browserTokenAfterChange issues the cookie right after a credential change.
// The change is stamped by the database clock, so the issue time is never
// put before it.
func (s *AuthService) browserTokenAfterChange(ctx context.Context, id shared.ID, old string) string {
	at := time.Now()
	st, err := s.userRepo.SignInStanding(ctx, id, []byte{})
	if err != nil {
		s.logger.Error("credential change time could not be read", "error", logger.SanitizeError(err))
	} else if c := st.CredentialsChangedAt; c != nil && c.After(at) {
		at = *c
	}
	return s.browserTokenAt(old, id, at)
}

func (s *AuthService) browserTokenAt(old string, id shared.ID, issued time.Time) string {
	entry := make([]byte, browserBodyLen, browserEntryLen)
	if _, err := rand.Read(entry[:browserNonceLen]); err != nil {
		return old
	}
	var kept []byte
	for _, e := range browserEntries(old) {
		if s.entryIsFor(e, id) {
			// The nonce, and with it the browser's count, survives a renewal.
			copy(entry, e[:browserNonceLen])
			continue
		}
		kept = append(kept, e...)
	}
	binary.BigEndian.PutUint64(entry[browserNonceLen:], uint64(issued.UnixMicro())) //nolint:gosec // positive
	entry = append(entry, s.signInMAC("browser", []byte(id.String()), entry)...)
	if over := len(kept) - (KnownBrowserAccounts-1)*browserEntryLen; over > 0 {
		kept = kept[over:]
	}
	return browserTokenVersion + base64.RawURLEncoding.EncodeToString(append(kept, entry...))
}

// signInPlace is where a try comes from.
type signInPlace struct {
	door userdom.Door
	// unknown: neither a known browser nor a known network.
	unknown bool
	// network is the keyed hash of the network, nil without an address.
	network []byte
}

// placeOf places a try on account id. For an id with no account it does the
// same work and answers "unknown place".
func (s *AuthService) placeOf(ctx context.Context, id shared.ID, ip, browser string) (signInPlace, error) {
	network := s.signInMAC("network", []byte(httpsec.NetworkKey(ip)))
	st, err := s.userRepo.SignInStanding(ctx, id, network)
	if err != nil {
		return signInPlace{}, err
	}
	p := signInPlace{door: userdom.Door{Kind: userdom.DoorNetwork, Key: network}, unknown: !st.KnownNetwork}
	if ip != "" {
		p.network = network
	}
	if nonce := s.knownBrowser(browser, id, st.CredentialsChangedAt); nonce != nil {
		p.door = userdom.Door{Kind: userdom.DoorBrowser, Key: s.signInMAC("browser-door", nonce)}
		p.unknown = false
	}
	return p, nil
}

func (s *AuthService) signInRule(reason string) userdom.FailedLogin {
	return userdom.FailedLogin{MaxAttempts: s.config.MaxLoginAttempts, Lockout: s.config.LockoutDuration, Reason: reason}
}

// trySignIn counts a checked password or code from place p and reports whether
// it was within the limit. A count that cannot be made refuses.
func (s *AuthService) trySignIn(ctx context.Context, id shared.ID, p signInPlace, right bool, reason string) bool {
	ok, err := s.userRepo.TrySignIn(ctx, id, userdom.DoorTry{Door: p.door, Unknown: p.unknown, Right: right, Rule: s.signInRule(reason)})
	if err != nil {
		s.logger.Error("sign-in try could not be counted; refused", "error", logger.SanitizeError(err))
		return false
	}
	return ok
}

// signInLocked is when place p may try again, or nil. A lock that cannot be
// read is reported as one minute.
func (s *AuthService) signInLocked(ctx context.Context, id shared.ID, p signInPlace) *time.Time {
	until, err := s.userRepo.SignInLock(ctx, id, p.door, p.unknown)
	if err != nil {
		s.logger.Error("sign-in lock could not be read; refused", "error", logger.SanitizeError(err))
		t := time.Now().Add(time.Minute)
		return &t
	}
	return until
}

// signedIn records a completed sign-in and returns the browser's new cookie.
func (s *AuthService) signedIn(ctx context.Context, id shared.ID, p signInPlace, browser string) string {
	if err := s.userRepo.SignedIn(ctx, id, p.door, p.network); err != nil {
		s.logger.Error("completed sign-in was not recorded", "error", logger.SanitizeError(err))
	}
	return s.browserToken(browser, id)
}

// ownSetupCode is the count of codes that prove a company account's setup.
// The other counts of signed-in checks carry the name of their reason.
const ownSetupCode = "setup_code"

var ownChecks = []string{userdom.FailedLoginWrongPassword, userdom.FailedLoginWrongCode, ownSetupCode} //nolint:gochecknoglobals // fixed list

// ownPlace is one count of a signed-in person's own checks: sign-in tries
// elsewhere do not touch it, and it pauses nothing but those checks.
// SECURITY: each kind of proof has its own, so that the right password never
// clears the wrong codes, which would allow guessing codes without end.
func (s *AuthService) ownPlace(id shared.ID, check string) signInPlace {
	return signInPlace{door: userdom.Door{Kind: userdom.DoorSignedIn, Key: s.signInMAC("signed-in", []byte(id.String()), []byte(check))}}
}

// ownLocked refuses every signed-in check while one of their counts is paused.
func (s *AuthService) ownLocked(ctx context.Context, id shared.ID) error {
	var last *time.Time
	for _, check := range ownChecks {
		if until := s.signInLocked(ctx, id, s.ownPlace(id, check)); until != nil && (last == nil || until.After(*last)) {
			last = until
		}
	}
	if last != nil {
		return accountLockedUntil(last)
	}
	return nil
}

// ownTry counts a signed-in person's checked password or code and refuses it,
// right or wrong, past the limit.
func (s *AuthService) ownTry(ctx context.Context, id shared.ID, right bool, check string) error {
	p, reason := s.ownPlace(id, check), check
	if check == ownSetupCode {
		reason = userdom.FailedLoginWrongCode
	}
	if s.trySignIn(ctx, id, p, right, reason) {
		// Only a right check of the same kind clears this count: signing in does not.
		if right {
			if err := s.userRepo.ClearSignInDoor(ctx, id, p.door); err != nil {
				s.logger.Error("sign-in count was not cleared", "error", logger.SanitizeError(err))
			}
		}
		return nil
	}
	if err := s.ownLocked(ctx, id); err != nil {
		return err
	}
	return accountLockedUntil(nil)
}
