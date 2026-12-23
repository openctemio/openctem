package sensor

// The one-line install command and the join value it carries
// (docs/architecture/sensor-pairing.md, "Onboarding: one install path").
//
// Security: the join value is public (an organization's short name and the
// platform's public fingerprints). It lets a sensor name its organization
// and recognise its platform; approval still needs the code and the
// fingerprint the host shows. The command pipes a script printed by the
// sensor image to a shell on the host, so it is offered only for an image
// pinned by digest.

import (
	"regexp"
	"strings"

	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/sensorproto/pairing"
)

// MinJoinSensor is the first sensor release that reads a join value and has
// the install command. It changes only when that contract does.
const MinJoinSensor = "v0.45.0"

// SupportsJoin reports whether the release a product installs reads a join
// value. A version that is not a release (an operator's own build) does not
// count.
func SupportsJoin(version string) bool {
	return releaseRE.MatchString(version) && sensordom.CompareVersions(version, MinJoinSensor) >= 0
}

// JoinValue is the join value of an organization's install commands. caPins
// is SensorTemplateData.CAPins.
func JoinValue(organization, platformKey, signingRoot, caPins string) (string, error) {
	j := pairing.Join{Organization: organization, PlatformKey: platformKey, JobSigningRoot: signingRoot}
	if caPins != "" {
		j.CASHA256 = strings.Split(caPins, ",")
	}
	return j.Encode()
}

var (
	pinnedImageRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}$`)
	releaseRE     = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)
	plainShellRE  = regexp.MustCompile(`^[A-Za-z0-9:/._@-]+$`)
)

// ShortInstallCommand is the one-line install command for a Docker host; ""
// when the image is not pinned by digest or there is no join value.
func ShortInstallCommand(image, baseURL, join string) string {
	if join == "" || !pinnedImageRE.MatchString(image) {
		return ""
	}
	if !plainShellRE.MatchString(baseURL) {
		baseURL = shellQuote(baseURL)
	}
	return "docker run --rm " + image + " install " + baseURL + " --join " + join + " | sh"
}
