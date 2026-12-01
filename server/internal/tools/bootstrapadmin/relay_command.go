package bootstrapadmin

// The run command of a feed relay sensor on another host
// (`bootstrap-admin sensor-token -feed-relay -print-run-command`,
// docs/rfcs/RFC-142-feed-relay.md, "Adding a relay sensor"). The platform
// host prints one block to paste on the relay host: it writes the relay's
// env file, local policy and compose file, takes the seccomp profile from the
// pinned image itself, and starts the relay.
//
// Everything in it is read on the platform host, never from the API: the
// job signer's public key (the relay pins it, so a compromised API cannot
// choose the key the relay trusts), the platform URL, and the image. The
// only secret is the single-use enrollment token. Every value is checked
// against a strict pattern before it is printed, because the output is a
// shell script.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	// relayTokenRe: octe_ and letters or digits (sensorkey format).
	relayTokenRe = regexp.MustCompile(`^octe_[A-Za-z0-9]{20,80}$`)
	// relayImageRe: registry/repository:tag[@sha256:digest], no shell
	// metacharacter.
	relayImageRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,200}(:[A-Za-z0-9._-]{1,128})?(@sha256:[a-f0-9]{64})?$`)
	// relayNameRe: the sensor name.
	relayNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// relayHostRe: a DNS name or IPv4 address, with an optional port.
	relayHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})(:[0-9]{1,5})?$`)
)

// relayRunParams is what the printed command carries.
type relayRunParams struct {
	APIURL     string
	Token      string
	SigningKey string // base64 Ed25519 public key of the job signer
	Image      string
	Name       string
	CASHA256   string // SHA-256 of the platform's root CA (private CA only)
	ExpiresAt  time.Time
}

// relayPolicy is the relay's local policy. A shared sensor does not start
// without one; the relay image runs no tool and contacts no target, so it
// allows no check at all.
const relayPolicy = `apiVersion: openctem.io/sensor-policy/v1
targets:
  allow_private: false
checks:
  allow: [refresh_content]
allow_custom_templates: false
allow_interactsh: false
`

// parseSigningKey accepts the base64 key `openctem-signer pubkey` prints
// (public_key: ...), alone or with that prefix, or the signer's published
// signer.pub file content.
func parseSigningKey(v string) (string, error) {
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "public_key:"))
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return "", errors.New("the job signer key must be the base64 Ed25519 public key `openctem-signer pubkey` prints")
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// readSigningKey reads the key from a value or a file (one is required).
func readSigningKey(value, file string) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file) // #nosec G304 -- operator-supplied path on the platform host
		if err != nil {
			return "", fmt.Errorf("job signer key file: %w", err)
		}
		for line := range strings.SplitSeq(string(b), "\n") {
			if k, err := parseSigningKey(line); err == nil {
				return k, nil
			}
		}
		return "", fmt.Errorf("job signer key file %s holds no base64 Ed25519 public key", file)
	}
	if value == "" {
		return "", errors.New("-signer-pub or -signer-pub-file is required (the job signer's public key, read on the platform host)")
	}
	return parseSigningKey(value)
}

// caFingerprint returns the SHA-256 of the first certificate of a PEM file
// (the platform's private root CA), "" for no file.
func caFingerprint(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	b, err := os.ReadFile(file) // #nosec G304 -- operator-supplied path on the platform host
	if err != nil {
		return "", fmt.Errorf("CA file: %w", err)
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("CA file %s: no PEM certificate", file)
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return "", fmt.Errorf("CA file %s: %w", file, err)
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

// normalizeAPIURL accepts https://host[:port] only (the relay refuses
// redirects and pins the job signer only over https).
func normalizeAPIURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") || !relayHostRe.MatchString(u.Host) {
		return "", errors.New("-api-url must be the platform's https://host[:port] (the address sensors reach)")
	}
	return "https://" + u.Host, nil
}

// validate checks every value that goes into the script.
func (p relayRunParams) validate() error {
	if _, err := normalizeAPIURL(p.APIURL); err != nil {
		return err
	}
	if !relayTokenRe.MatchString(p.Token) {
		return errors.New("the enrollment token is not well formed")
	}
	if _, err := parseSigningKey(p.SigningKey); err != nil {
		return err
	}
	if !relayImageRe.MatchString(p.Image) || !strings.Contains(p.Image, "-relay") {
		return errors.New("-image must be the sensor's relay image (ghcr.io/openctemio/sensor:<version>-relay[@sha256:...])")
	}
	if p.Name != "" && !relayNameRe.MatchString(p.Name) {
		return errors.New("-name: letters, digits, dot, dash and underscore, at most 64")
	}
	if p.CASHA256 != "" {
		if b, err := hex.DecodeString(p.CASHA256); err != nil || len(b) != sha256.Size {
			return errors.New("the CA fingerprint is not a SHA-256")
		}
	}
	return nil
}

// relayRunCommand renders the block to paste on the relay host. It runs in
// a subshell (set -eu there only), writes into ~/openctem-relay with umask
// 077 (the env file holds the token), and starts the relay as its own
// compose project.
func relayRunCommand(p relayRunParams) (string, error) {
	if err := p.validate(); err != nil {
		return "", err
	}
	api, _ := normalizeAPIURL(p.APIURL)
	key, _ := parseSigningKey(p.SigningKey)
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("# OpenCTEM feed relay sensor. Paste on the relay host (Docker with compose v2).\n")
	w("# The token is single use and expires %s; the job signer key is public.\n", p.ExpiresAt.UTC().Format(time.RFC3339))
	w("(\n")
	w("set -eu\n")
	w("umask 077\n")
	w("mkdir -p \"$HOME/openctem-relay\"\n")
	w("cd \"$HOME/openctem-relay\"\n")
	w("cat > relay.env <<'EOF'\n")
	w("SENSOR_API_URL=%s\n", api)
	w("SENSOR_INSTANCE_ENROLLMENT_TOKEN=%s\n", p.Token)
	w("SENSOR_JOB_SIGNING_KEYS=%s\n", key)
	if p.Name != "" {
		w("SENSOR_NAME=%s\n", p.Name)
	}
	if p.CASHA256 != "" {
		w("SENSOR_CA_SHA256=%s\n", p.CASHA256)
	}
	w("EOF\n")
	w("cat > sensor-policy.yaml <<'EOF'\n%sEOF\n", relayPolicy)
	w("cat > compose.yml <<'EOF'\n")
	w(`services:
  relay-sensor:
    image: %s
    env_file: relay.env
    environment:
      SENSOR_SHARED_MODE: "1"
      SENSOR_FEED_RELAY: "1"
      SENSOR_SANDBOX: required
      SENSOR_SANDBOX_NETWORK: required
      SENSOR_LOCAL_POLICY: /etc/openctem/sensor-policy.yaml
      SENSOR_STATE_DIR: /var/lib/openctem/state
      SENSOR_OUTBOX_DIR: /var/lib/openctem/outbox
    volumes:
      - relay-data:/var/lib/openctem
      - ./sensor-policy.yaml:/etc/openctem/sensor-policy.yaml:ro
    tmpfs:
      - /tmp
    read_only: true
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
      - seccomp=./seccomp.json
    restart: unless-stopped
    deploy:
      resources:
        limits:
          memory: 256m
          cpus: "0.5"
          pids: 128
    logging:
      driver: json-file
      options:
        max-size: "20m"
        max-file: "5"
volumes:
  relay-data: {}
`, p.Image)
	w("EOF\n")
	w("chmod 0644 sensor-policy.yaml compose.yml\n")
	w("# The seccomp profile comes from the image itself.\n")
	w("docker run --rm --network none %s seccomp-profile > seccomp.json\n", p.Image)
	w("chmod 0644 seccomp.json\n")
	w("docker compose -p openctem-relay up -d\n")
	w("echo 'Started. Check: docker compose -p openctem-relay logs relay-sensor (\"Enrolled: shared sensor\", then \"Feed relay: on\")'\n")
	w(")\n")
	return b.String(), nil
}
