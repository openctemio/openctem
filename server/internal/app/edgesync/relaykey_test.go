package edgesync

// The relay key has to land in the data volume of the sensor that will use
// it: a sensor installed to bring in outside results has a volume of its own.

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
)

// runWithFakeDocker runs one returned command in a shell where `docker` only
// records what it was asked, and answers `volume inspect` for the volumes the
// host is said to have. It returns the `docker run` it was given.
func runWithFakeDocker(t *testing.T, script string, volumes ...string) string {
	t.Helper()
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	fake := "#!/bin/sh\n" +
		"if [ \"$1 $2\" = 'volume inspect' ]; then case \" $HAVE \" in *\" $3 \"*) exit 0;; esac; exit 1; fi\n" +
		"echo \"$*\" >> \"$CALLS\"\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(fake), 0o700); err != nil { //nolint:gosec // G306: the fake has to run
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), "sh", "-ec", script)
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "CALLS=" + calls, "HAVE=" + strings.Join(volumes, " ")}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the command failed: %v\n%s\n%s", err, out, script)
	}
	got, err := os.ReadFile(calls) //nolint:gosec // G304: written by the fake above
	if err != nil {
		t.Fatalf("docker was not run: %v\n%s", err, script)
	}
	return strings.TrimSpace(string(got))
}

func TestInstallCommand_RelayKeyVolume(t *testing.T) {
	for _, transport := range []edgelink.Transport{edgelink.TransportTunnel, edgelink.TransportPublic} {
		var allowed []netip.Prefix
		if transport == edgelink.TransportPublic {
			allowed = append(allowed, netip.MustParsePrefix("192.0.2.7/32"))
		}
		cmds, _ := setupCommands(setup{code: "c", image: "img:v1", mailbox: "m", transport: transport, allowed: allowed})
		script := ""
		for _, c := range cmds {
			if strings.Contains(c.Text, "edge relay-key") {
				script = c.Text
			}
		}
		for _, tc := range []struct {
			name    string
			volumes []string
			want    string
		}{
			{"a sensor installed to bring in outside results", []string{"openctem-bring-in-data"}, "openctem-bring-in-data"},
			{"both on one host", []string{"openctem-sensor-data", "openctem-bring-in-data"}, "openctem-bring-in-data"},
			{"an ordinary sensor", []string{"openctem-sensor-data"}, "openctem-sensor-data"},
		} {
			t.Run(string(transport)+"/"+tc.name, func(t *testing.T) {
				run := runWithFakeDocker(t, script, tc.volumes...)
				if !strings.Contains(run, " -v "+tc.want+":/var/lib/openctem img:v1 edge relay-key") {
					t.Errorf("the key goes to the wrong volume: docker %s", run)
				}
			})
		}
	}
}
