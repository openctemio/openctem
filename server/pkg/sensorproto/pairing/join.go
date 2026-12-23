package pairing

// The join value of an install command: which organization a new sensor is
// for, and the platform's public trust anchors, so the sensor knows them
// before its first contact instead of trusting whatever answers.
//
//	acme.AQE…            <organization slug>.<base64url, no padding>
//
// The bytes are the version (1), then fields of one type byte and 32 bytes,
// then the first 4 bytes of SHA-256("openctem/sensor-join/v1" ‖ 0 ‖ slug ‖ 0
// ‖ everything before them). The checksum finds a cut or mistyped copy; it
// is not a signature. The value holds no secret and gives no right: who has
// it can open a pairing request, which an administrator of that
// organization still has to approve.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Field types of a join value. A sensor leaves out a type it does not know
// below joinRequired and refuses the value from there on.
const (
	joinVersion     = 1
	joinPlatformKey = 1
	joinSigningRoot = 2
	joinCA          = 3
	joinRequired    = 128

	joinDomain   = "openctem/sensor-join/v1"
	joinSumSize  = 4
	joinField    = 1 + sha256.Size
	maxJoinCAs   = 4
	maxJoinSlug  = 100
	maxJoinValue = 4096
	signingRootP = "SHA256:"
)

var joinSlugRE = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

var (
	// ErrJoinDamaged: the value was cut or changed on the way.
	//
	//lint:ignore ST1005 the sentence is shown to the operator as is
	ErrJoinDamaged = errors.New("The join value (--join or SENSOR_JOIN) is incomplete or was changed. Copy the whole command again.") //nolint:staticcheck // ST1005, as above
	// ErrJoinNewer: the value says something this sensor must understand
	// and does not.
	//
	//lint:ignore ST1005 the sentence is shown to the operator as is
	ErrJoinNewer = errors.New("The join value (--join or SENSOR_JOIN) is made for a newer sensor. Copy the whole command again, its sensor version included.") //nolint:staticcheck // ST1005, as above
)

// Join is what an install command tells a new sensor.
type Join struct {
	// Organization is the slug of the organization the sensor is for.
	Organization string
	// PlatformKey is the thumbprint of the platform's pairing key
	// (sensorsig.Thumbprint). Always set.
	PlatformKey string
	// JobSigningRoot is the job-signing root's key id ("SHA256:<hex>"); ""
	// when the platform has none.
	JobSigningRoot string
	// CASHA256 are the SHA-256 fingerprints (hex) of the platform's private
	// CA certificates; none for a publicly trusted platform.
	CASHA256 []string
	// Ignored counts fields a newer platform added that this sensor can do
	// without.
	Ignored int
}

func joinSum(slug string, body []byte) []byte {
	h := sha256.New()
	h.Write([]byte(joinDomain + "\x00" + slug + "\x00"))
	h.Write(body)
	return h.Sum(nil)[:joinSumSize]
}

// Encode writes the join value.
func (j Join) Encode() (string, error) {
	if len(j.Organization) > maxJoinSlug || !joinSlugRE.MatchString(j.Organization) {
		return "", errors.New("pairing: join value: the organization is not a slug")
	}
	key, err := DecodeFixed(j.PlatformKey, sha256.Size)
	if err != nil {
		return "", fmt.Errorf("pairing: join value: platform key: %w", err)
	}
	body := append([]byte{joinVersion, joinPlatformKey}, key...)
	if j.JobSigningRoot != "" {
		h, ok := strings.CutPrefix(j.JobSigningRoot, signingRootP)
		root, err := hex.DecodeString(h)
		if !ok || err != nil || len(root) != sha256.Size {
			return "", errors.New("pairing: join value: the job-signing root is not SHA256:<64 hex digits>")
		}
		body = append(append(body, joinSigningRoot), root...)
	}
	if len(j.CASHA256) > maxJoinCAs {
		return "", fmt.Errorf("pairing: join value: more than %d CA fingerprints", maxJoinCAs)
	}
	for _, f := range j.CASHA256 {
		ca, err := hex.DecodeString(f)
		if err != nil || len(ca) != sha256.Size {
			return "", errors.New("pairing: join value: a CA fingerprint is not 64 hex digits")
		}
		body = append(append(body, joinCA), ca...)
	}
	return j.Organization + "." + b64url.EncodeToString(append(body, joinSum(j.Organization, body)...)), nil
}

// ParseJoin reads a join value: all of it, or ErrJoinDamaged or
// ErrJoinNewer and nothing.
func ParseJoin(s string) (*Join, error) {
	s = strings.TrimSpace(s)
	slug, enc, ok := strings.Cut(s, ".")
	if !ok || len(s) > maxJoinValue || len(slug) > maxJoinSlug || !joinSlugRE.MatchString(slug) {
		return nil, ErrJoinDamaged
	}
	raw, err := b64url.Strict().DecodeString(enc)
	if err != nil || len(raw) <= joinSumSize {
		return nil, ErrJoinDamaged
	}
	body, sum := raw[:len(raw)-joinSumSize], raw[len(raw)-joinSumSize:]
	if !bytes.Equal(sum, joinSum(slug, body)) {
		return nil, ErrJoinDamaged
	}
	if body[0] != joinVersion {
		return nil, ErrJoinNewer
	}
	j := &Join{Organization: slug}
	for body = body[1:]; len(body) > 0; body = body[joinField:] {
		if len(body) < joinField {
			return nil, ErrJoinDamaged
		}
		v := body[1:joinField]
		switch typ := body[0]; {
		case typ == joinPlatformKey && j.PlatformKey == "":
			j.PlatformKey = Encode(v)
		case typ == joinSigningRoot && j.JobSigningRoot == "":
			j.JobSigningRoot = signingRootP + hex.EncodeToString(v)
		case typ == joinCA && len(j.CASHA256) < maxJoinCAs:
			j.CASHA256 = append(j.CASHA256, hex.EncodeToString(v))
		case typ <= joinCA:
			return nil, ErrJoinDamaged
		case typ >= joinRequired:
			return nil, ErrJoinNewer
		default:
			j.Ignored++
		}
	}
	if j.PlatformKey == "" {
		return nil, ErrJoinDamaged
	}
	return j, nil
}
