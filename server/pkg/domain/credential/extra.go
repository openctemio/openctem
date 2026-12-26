package credential

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// An import may carry free fields next to the known ones (context.extra). A
// feed calls its password field whatever it likes, so a name cannot prove
// that a value is harmless. Only the fields of readableExtra are stored
// readable, as extra_<name>. All others are sealed together, like the leaked
// secret itself: the row keeps their names (DetailExtraNames) and, when the
// organization keeps leaked values, one ciphertext (DetailExtraCiphertext).
const (
	// DetailExtraCiphertext holds the sealed free fields, a JSON object.
	DetailExtraCiphertext = "extra_enc"
	// DetailExtraScheme records how DetailExtraCiphertext was sealed.
	DetailExtraScheme = "extra_enc_scheme"
	// DetailExtraNames lists the free fields that are not stored readable.
	DetailExtraNames = "extra_sealed_fields"

	detailExtraPrefix = "extra_"
	// maxReadableExtra bounds a readable value: a longer one is not the
	// short fact its name promises.
	maxReadableExtra = 200
)

// readableExtra are the free fields that describe a leak and carry no secret.
var readableExtra = map[string]bool{
	"score": true, "confidence": true, "country": true, "country_code": true,
	"region": true, "language": true, "os": true, "operating_system": true,
	"computer_name": true, "malware_family": true, "infected_at": true,
	"published_at": true, "leaked_at": true, "record_id": true,
	"external_id": true, "category": true, "hash_type": true,
	"department": true, "job_title": true,
}

// isReadableExtra reports whether a free field may be stored and shown as is:
// a known name with a short plain value (a nested value could hold anything).
func isReadableExtra(name string, value any) bool {
	if !readableExtra[name] {
		return false
	}
	switch v := value.(type) {
	case string:
		return len(v) <= maxReadableExtra
	case bool, int, int64, float64, json.Number:
		return true
	}
	return false
}

// SealExtra adds an import's free fields to details for an organization:
// known harmless ones readable, all others sealed. Without store the sealed
// values are not kept. It returns the names of the fields that are not
// readable, sorted. Fields of an earlier import of the same leak that this one
// replaces are removed, so no older clear copy stays next to the sealed one.
func (p *SecretProtector) SealExtra(tenantID shared.ID, details, extra map[string]any, store bool) ([]string, error) {
	if details == nil || len(extra) == 0 {
		return nil, nil
	}
	sealed := make(map[string]any)
	names := make([]string, 0, len(extra))
	for k, v := range extra {
		if isReadableExtra(k, v) {
			details[detailExtraPrefix+k] = v
			continue
		}
		sealed[k] = v
		names = append(names, k)
	}
	if len(names) == 0 {
		return nil, nil
	}
	slices.Sort(names)
	details[DetailExtraNames] = names
	if !store {
		return names, nil
	}
	raw, err := json.Marshal(sealed)
	if err != nil {
		return nil, fmt.Errorf("%w: the extra fields are not valid JSON", shared.ErrValidation)
	}
	ct, err := p.enc.EncryptString(string(raw))
	if err != nil {
		return nil, fmt.Errorf("seal the extra fields of organization %s: %w", tenantID, err)
	}
	details[DetailExtraCiphertext] = ct
	details[DetailExtraScheme] = p.scheme()
	return names, nil
}

// OpenExtra returns the sealed free fields of details, nil when none are kept.
func (p *SecretProtector) OpenExtra(details map[string]any) (map[string]any, error) {
	plain, _ := details[DetailExtraCiphertext].(string)
	if plain == "" {
		return nil, nil
	}
	if details[DetailExtraScheme] != SecretSchemeNone {
		var err error
		if plain, err = p.enc.DecryptString(plain); err != nil || !p.real {
			return nil, ErrSecretUnreadable
		}
	}
	var extra map[string]any
	if err := json.Unmarshal([]byte(plain), &extra); err != nil {
		return nil, ErrSecretUnreadable
	}
	return extra, nil
}

// needsExtraSealing reports free fields stored without a key while this
// protector has one.
func (p *SecretProtector) needsExtraSealing(details map[string]any) bool {
	return p.real && details[DetailExtraScheme] == SecretSchemeNone
}

// resealExtra encrypts free fields that were stored without a key.
func (p *SecretProtector) resealExtra(details map[string]any) error {
	if !p.needsExtraSealing(details) {
		return nil
	}
	plain, _ := details[DetailExtraCiphertext].(string)
	ct, err := p.enc.EncryptString(plain)
	if err != nil {
		return fmt.Errorf("seal the extra fields of a leaked credential: %w", err)
	}
	details[DetailExtraCiphertext] = ct
	details[DetailExtraScheme] = SecretSchemeAESGCM
	return nil
}

// redactExtra removes the sealed copy from details and masks every free field
// that is not known to be harmless: rows written before free fields were
// sealed hold them in clear.
func redactExtra(details map[string]any) {
	delete(details, DetailExtraCiphertext)
	delete(details, DetailExtraScheme)
	for k, v := range details {
		name, ok := strings.CutPrefix(k, detailExtraPrefix)
		if ok && k != DetailExtraNames && !isReadableExtra(name, v) {
			details[k] = RedactedValue
		}
	}
}
