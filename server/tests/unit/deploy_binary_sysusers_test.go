package unit

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// The sensor container runs as uid and gid 999. An account of a program-file
// install must not take that id, or a file it may read on the host is also
// readable by a sensor that mounts it.
func TestDeployBinaryAccountsNeverUseTheSensorID(t *testing.T) {
	raw, err := os.ReadFile("../../../deploy/binary/systemd/openctem.sysusers")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || (f[0] != "u" && f[0] != "g") {
			continue
		}
		seen++
		id, _, _ := strings.Cut(f[2], ":")
		n, err := strconv.Atoi(id)
		if err != nil || n <= 0 || n >= 999 {
			t.Errorf("%s %s has id %q, want a fixed id below 999", f[0], f[1], id)
		}
	}
	if seen < 5 {
		t.Fatalf("read %d accounts, want 5", seen)
	}
}
