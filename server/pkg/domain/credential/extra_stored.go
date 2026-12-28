package credential

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// MaxReadableExtra bounds, in bytes, a free field that may stay readable.
const MaxReadableExtra = maxReadableExtra

// ErrNoEncryptionKey is returned when something has to be encrypted and no
// platform key is configured.
var ErrNoEncryptionKey = errors.New("no encryption key is configured (APP_ENCRYPTION_KEY)")

// ReadableExtraNames are the names of the free fields that may stay readable.
func ReadableExtraNames() []string { return slices.Sorted(maps.Keys(readableExtra)) }

// clearExtra returns the free fields that are stored readable and should not
// be: rows written before free fields were sealed.
func clearExtra(details map[string]any) map[string]any {
	out := make(map[string]any)
	for k, v := range details {
		name, ok := strings.CutPrefix(k, detailExtraPrefix)
		if !ok || v == RedactedValue || isReadableExtra(name, v) {
			continue
		}
		switch k {
		case DetailExtraNames, DetailExtraScheme:
			continue
		case DetailExtraCiphertext:
			// With a scheme next to it this is the sealed copy; without one
			// it is a field an old import called "enc".
			if _, sealed := details[DetailExtraScheme]; sealed {
				continue
			}
		}
		out[name] = v
	}
	return out
}

// SealStoredExtra encrypts the free fields that details still holds readable,
// together with those sealed before; where both hold a field, the sealed value
// is the newer one and stays. It reports whether details changed. When the
// fields cannot be encrypted or the sealed ones cannot be opened, details is
// left as it is.
func (p *SecretProtector) SealStoredExtra(tenantID shared.ID, details map[string]any) (bool, error) {
	if !p.real {
		return false, ErrNoEncryptionKey
	}
	fields := clearExtra(details)
	if len(fields) == 0 {
		return false, nil
	}
	if _, stray := fields["enc"]; !stray || details[DetailExtraScheme] != nil {
		sealed, err := p.OpenExtra(details)
		if err != nil {
			return false, err
		}
		maps.Copy(fields, sealed)
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return false, fmt.Errorf("%w: the extra fields are not valid JSON", shared.ErrValidation)
	}
	ct, err := p.enc.EncryptString(string(raw))
	if err != nil {
		return false, fmt.Errorf("seal the extra fields of organization %s: %w", tenantID, err)
	}
	names := make(map[string]bool, len(fields))
	// Names of fields whose value was not kept stay listed.
	if old, ok := details[DetailExtraNames].([]any); ok {
		for _, n := range old {
			if s, ok := n.(string); ok {
				names[s] = true
			}
		}
	}
	for name := range fields {
		names[name] = true
		delete(details, detailExtraPrefix+name)
	}
	details[DetailExtraNames] = slices.Sorted(maps.Keys(names))
	details[DetailExtraCiphertext] = ct
	details[DetailExtraScheme] = p.scheme()
	return true, nil
}

// decodeExtra reads sealed fields; a long number keeps every digit.
func decodeExtra(plain string) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader([]byte(plain)))
	dec.UseNumber()
	var extra map[string]any
	if err := dec.Decode(&extra); err != nil {
		return nil, err
	}
	return extra, nil
}
