package recoverykit

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// Status of one verify line.
type Status string

const (
	Pass Status = "PASS"
	Fail Status = "FAIL"
	Info Status = "INFO"
)

// Check is one line of the restore drill.
type Check struct {
	Item   string
	Status Status
	Detail string
}

// partOnly limits a part to the files a restore needs: the gateway's root
// (its intermediate is renewed by the gateway on its own every few days),
// the sensor CA file, and the backup cipher_pass.
var partOnly = map[string]map[string]bool{
	PartGatewayCA:     {"root.crt": true, "root.key": true},
	PartSensorCA:      {"sensor-ca.pem": true},
	PartBackupSecrets: {"cipher_pass": true},
}

var partLabel = map[string]string{
	PartSignerKeys:    "job signer key",
	PartGatewayCA:     "platform CA (gateway)",
	PartSensorCA:      "sensor CA",
	PartBackupSecrets: "backup cipher_pass",
}

// secretName reports whether a .env setting holds a secret, by the naming
// rule the settings follow.
func secretName(n string) bool {
	for _, s := range []string{"_PASSWORD", "_SECRET", "_KEY", "_TOKEN", "_PEPPER", "_KEYS"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return n == "APP_ENCRYPTION_KEY_PREVIOUS" || n == "SENSOR_KEY_PEPPER_PREVIOUS"
}

// Verify compares an opened kit with an installation: the live sources (any
// may be empty: a restore drill on a new host) and the key check values the
// running API reported (nil when it does not run). It never returns or
// prints a secret value: keys are compared by their check values, files by
// their bytes.
func Verify(k *Kit, live Sources, running map[string]string) []Check {
	checks := []Check{{Item: "kit contents", Status: Pass,
		Detail: fmt.Sprintf("%d files, every checksum matches", len(k.Manifest.Files))}}

	var liveEnv map[string]string
	if live.EnvFile != "" {
		if b, err := readSmall(live.EnvFile); err == nil {
			liveEnv = ParseEnv(b)
		}
	}
	kitEnv := ParseEnv(k.Files[PartEnv+"/.env"])

	for _, name := range checkedKeys {
		kitCheck, inKit := k.Manifest.KeyChecks[name]
		liveVal := liveEnv[name]
		runCheck, runOK := running[name]
		switch {
		case !inKit && liveVal == "" && (!runOK || runCheck == ""):
			if name != "APP_ENCRYPTION_KEY_PREVIOUS" {
				checks = append(checks, Check{name, Info, "not set here or in the kit"})
			}
			continue
		case !inKit:
			checks = append(checks, Check{name, Fail, "set on this installation but not in the kit: make a new kit"})
			continue
		}
		if liveEnv == nil && running == nil {
			checks = append(checks, Check{name, Info, "in the kit; no installation here to compare with"})
			continue
		}
		var problems, matched []string
		switch {
		case liveEnv == nil:
		case liveVal == "":
			problems = append(problems, "not in this host's .env")
		case KeyCheck(name, liveVal) != kitCheck:
			problems = append(problems, "DIFFERS from this host's .env")
		default:
			matched = append(matched, "this host's .env")
		}
		if running != nil {
			switch {
			case !runOK || runCheck == "":
				problems = append(problems, "the running API has none")
			case runCheck != kitCheck:
				problems = append(problems, "DIFFERS from the running API")
			default:
				matched = append(matched, "the running API")
			}
		}
		if len(problems) > 0 {
			checks = append(checks, Check{name, Fail, strings.Join(problems, "; ")})
		} else {
			checks = append(checks, Check{name, Pass, "matches " + strings.Join(matched, " and ")})
		}
	}

	// Other secrets: a changed one means the kit is older than this .env.
	if liveEnv != nil {
		var changed, missing []string
		for n, v := range liveEnv {
			if !secretName(n) || v == "" || containsKey(checkedKeys, n) {
				continue
			}
			kv, ok := kitEnv[n]
			switch {
			case !ok:
				missing = append(missing, n)
			case kv != v:
				changed = append(changed, n)
			}
		}
		sort.Strings(changed)
		sort.Strings(missing)
		switch {
		case len(changed)+len(missing) == 0:
			checks = append(checks, Check{"other .env secrets", Pass, "the same as this host's .env"})
		default:
			var d []string
			if len(changed) > 0 {
				d = append(d, "changed since the kit: "+strings.Join(changed, ", "))
			}
			if len(missing) > 0 {
				d = append(d, "not in the kit: "+strings.Join(missing, ", "))
			}
			checks = append(checks, Check{"other .env secrets", Fail, strings.Join(d, "; ") + " (make a new kit)"})
		}
	}

	for _, p := range []struct{ part, dir string }{
		{PartSignerKeys, live.SignerKeysDir}, {PartGatewayCA, live.GatewayPKIDir},
		{PartSensorCA, live.SensorCADir}, {PartBackupSecrets, live.BackupSecretsDir},
	} {
		checks = append(checks, comparePart(k, p.part, p.dir))
	}
	return checks
}

func comparePart(k *Kit, part, dir string) Check {
	label := partLabel[part]
	kitFiles := k.PartFiles(part)
	var liveFiles map[string][]byte
	if dir != "" {
		if _, err := os.Stat(dir); err == nil {
			got, err := readDir(dir, partOnly[part])
			if err != nil {
				return Check{label, Fail, "cannot read this installation's copy: " + err.Error()}
			}
			liveFiles = map[string][]byte{}
			for _, f := range got {
				liveFiles[f.Path] = f.data
			}
		}
	}
	switch {
	case len(kitFiles) == 0 && len(liveFiles) == 0:
		return Check{label, Info, "not used here and not in the kit"}
	case len(kitFiles) == 0:
		return Check{label, Fail, "exists on this installation but not in the kit: make a new kit"}
	case liveFiles == nil || len(liveFiles) == 0:
		return Check{label, Info, "in the kit; not on this host (restore it from the kit)"}
	case equalFiles(kitFiles, liveFiles):
		return Check{label, Pass, "matches this installation"}
	default:
		return Check{label, Fail, "DIFFERS from this installation: the kit is older than a key change, make a new kit"}
	}
}

func containsKey(list []string, n string) bool {
	for _, x := range list {
		if x == n {
			return true
		}
	}
	return false
}

// Passed reports whether no line failed.
func Passed(checks []Check) bool {
	for _, c := range checks {
		if c.Status == Fail {
			return false
		}
	}
	return true
}
