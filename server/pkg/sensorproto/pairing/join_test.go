package pairing_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/sensorproto/pairing"
)

func b64(b byte) string   { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
func hex32(b byte) string { return hex.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

// joinValue writes a join value by hand, checksum included, so a test can
// say things Encode never would.
func joinValue(slug string, version byte, fields ...byte) string {
	body := append([]byte{version}, fields...)
	sum := sha256.Sum256([]byte("openctem/sensor-join/v1\x00" + slug + "\x00" + string(body)))
	return slug + "." + base64.RawURLEncoding.EncodeToString(append(body, sum[:4]...))
}

func field(typ, b byte) []byte { return append([]byte{typ}, bytes.Repeat([]byte{b}, 32)...) }

func full() pairing.Join {
	return pairing.Join{Organization: "acme", PlatformKey: b64(1), JobSigningRoot: "SHA256:" + hex32(2),
		CASHA256: []string{hex32(3), hex32(4), hex32(5), hex32(6)}}
}

func TestJoin_RoundTrip(t *testing.T) {
	for name, j := range map[string]pairing.Join{
		"everything":        full(),
		"platform key only": {Organization: "acme-2", PlatformKey: b64(9)},
	} {
		s, err := j.Encode()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.HasPrefix(s, j.Organization+".") || strings.ContainsAny(s, " '\"$`\\&;|<>()*?#!") {
			t.Errorf("%s: %q does not name the organization, or needs shell quoting", name, s)
		}
		got, err := pairing.ParseJoin("  " + s + "\n")
		if err != nil || !reflect.DeepEqual(*got, j) {
			t.Errorf("%s: parsed %+v (%v), want %+v", name, got, err, j)
		}
	}
}

func TestJoin_EncodeRefuses(t *testing.T) {
	for name, change := range map[string]func(*pairing.Join){
		"no organization":    func(j *pairing.Join) { j.Organization = "" },
		"not a slug":         func(j *pairing.Join) { j.Organization = "Acme Inc" },
		"a dot in the slug":  func(j *pairing.Join) { j.Organization = "a.b" },
		"no platform key":    func(j *pairing.Join) { j.PlatformKey = "" },
		"short platform key": func(j *pairing.Join) { j.PlatformKey = "AAAA" },
		"root without form":  func(j *pairing.Join) { j.JobSigningRoot = hex32(2) },
		"five CAs":           func(j *pairing.Join) { j.CASHA256 = append(j.CASHA256, hex32(7)) },
		"CA not hex":         func(j *pairing.Join) { j.CASHA256[0] = "zz" },
	} {
		j := full()
		change(&j)
		if s, err := j.Encode(); err == nil {
			t.Errorf("%s: encoded as %q", name, s)
		}
	}
}

// Whatever was lost or changed on the way (a cut copy, a changed letter,
// another organization's name), the value is refused as a whole.
func TestJoin_DamagedIsRefused(t *testing.T) {
	s, err := full().Encode()
	if err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{"empty": "", "no dot": "acme", "no organization": s[4:], "nothing after the dot": "acme.",
		"other organization": "evil" + s[4:], "not base64": "acme.***", "trailing text": s + " x", "too long": s + strings.Repeat("A", 5000),
		"no platform key":    joinValue("acme", 1, field(2, 2)...),
		"platform key twice": joinValue("acme", 1, append(field(1, 1), field(1, 2)...)...),
		"root twice":         joinValue("acme", 1, append(field(1, 1), append(field(2, 1), field(2, 2)...)...)...),
		"half a field":       joinValue("acme", 1, append(field(1, 1), 3, 3, 3)...),
		"bad slug":           joinValue("Acme", 1, field(1, 1)...),
	}
	for i := len("acme."); i < len(s); i++ {
		bad["cut at "+s[:i]] = s[:i]
		c := byte('A')
		if s[i] == c {
			c = 'B'
		}
		bad["changed at "+s[:i]] = s[:i] + string(c) + s[i+1:]
	}
	for name, v := range bad {
		if j, err := pairing.ParseJoin(v); !errors.Is(err, pairing.ErrJoinDamaged) || j != nil {
			t.Fatalf("%.40s: parsed %+v, %v; want ErrJoinDamaged", name, j, err)
		}
	}
}

// A later platform may add fields: one the sensor can do without is left
// out, one it must understand (type 128 and above) or a new version is
// refused as newer, never partly used.
func TestJoin_NewerFields(t *testing.T) {
	j, err := pairing.ParseJoin(joinValue("acme", 1, append(field(1, 1), field(100, 7)...)...))
	if err != nil || j.PlatformKey != b64(1) || j.Ignored != 1 {
		t.Fatalf("optional field: %+v, %v", j, err)
	}
	for name, v := range map[string]string{
		"required field": joinValue("acme", 1, append(field(1, 1), field(128, 7)...)...),
		"new version":    joinValue("acme", 2, field(1, 1)...),
	} {
		if j, err := pairing.ParseJoin(v); !errors.Is(err, pairing.ErrJoinNewer) || j != nil {
			t.Errorf("%s: %+v, %v; want ErrJoinNewer", name, j, err)
		}
	}
}
