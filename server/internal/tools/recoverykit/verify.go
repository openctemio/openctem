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

var partLabel = map[string]string{
	PartSignerKeys:    "job signer key",
	PartGatewayCA:     "platform CA (gateway)",
	PartSensorCA:      "sensor CA",
	PartBackupSecrets: "backup cipher_pass",
	PartSecrets:       "secret files",
}

// secretName reports whether a .env setting holds a secret, by the naming
// rule the settings follow.
func secretName(n string) bool {
	for _, s := range []string{"_PASSWORD", "_SECRET", "_KEY", "_TOKEN", "_PEPPER", "_KEYS"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return n == keyEncryptionPrevious || n == "SENSOR_KEY_PEPPER_PREVIOUS"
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
	// The keys of this installation: its .env, else its secrets directory.
	liveKeys, where := liveEnv, "this host's .env"
	if liveKeys == nil && live.SecretsDir != "" {
		if _, err := os.Stat(live.SecretsDir); err == nil {
			if vals, err := secretFileValues(live.SecretsDir); err == nil {
				liveKeys, where = vals, "this host's secret files"
			}
		}
	}
	for _, name := range checkedKeys {
		if c, ok := checkKey(k, name, liveKeys, where, running); ok {
			checks = append(checks, c)
		}
	}
	if liveEnv != nil {
		checks = append(checks, checkOtherEnv(ParseEnv(k.Files[PartEnv+"/.env"]), liveEnv))
	}
	for _, p := range []struct{ part, dir string }{
		{PartSecrets, live.SecretsDir}, {PartSignerKeys, live.SignerKeysDir}, {PartGatewayCA, live.GatewayPKIDir},
		{PartSensorCA, live.SensorCADir}, {PartBackupSecrets, live.BackupSecretsDir},
	} {
		c := comparePart(k, p.part, p.dir)
		if p.part == PartSecrets && c.Status == Info && len(k.PartFiles(PartSecrets)) == 0 {
			continue // a Compose installation keeps its secrets in .env
		}
		checks = append(checks, c)
	}
	return checks
}

// checkKey compares one checked key of the kit with this installation's copy
// (liveKeys, nil when there is none) and the running API's check value.
// ok is false when there is nothing to report.
func checkKey(k *Kit, name string, liveKeys map[string]string, where string, running map[string]string) (Check, bool) {
	kitCheck, inKit := k.Manifest.KeyChecks[name]
	liveVal := liveKeys[name]
	runCheck, runOK := running[name]
	switch {
	case !inKit && liveVal == "" && (!runOK || runCheck == ""):
		if name == keyEncryptionPrevious {
			return Check{}, false
		}
		return Check{name, Info, "not set here or in the kit"}, true
	case !inKit:
		return Check{name, Fail, "set on this installation but not in the kit: make a new kit"}, true
	case liveKeys == nil && running == nil:
		return Check{name, Info, "in the kit; no installation here to compare with"}, true
	}
	var problems, matched []string
	switch {
	case liveKeys == nil:
	case liveVal == "":
		problems = append(problems, "not in "+where)
	case KeyCheck(name, liveVal) != kitCheck:
		problems = append(problems, "DIFFERS from "+where)
	default:
		matched = append(matched, where)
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
		return Check{name, Fail, strings.Join(problems, "; ")}, true
	}
	return Check{name, Pass, "matches " + strings.Join(matched, " and ")}, true
}

// checkOtherEnv: a changed secret in .env means the kit is older than it.
func checkOtherEnv(kitEnv, liveEnv map[string]string) Check {
	const item = "other .env secrets"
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
	if len(changed)+len(missing) == 0 {
		return Check{item, Pass, "the same as this host's .env"}
	}
	sort.Strings(changed)
	sort.Strings(missing)
	var d []string
	if len(changed) > 0 {
		d = append(d, "changed since the kit: "+strings.Join(changed, ", "))
	}
	if len(missing) > 0 {
		d = append(d, "not in the kit: "+strings.Join(missing, ", "))
	}
	return Check{item, Fail, strings.Join(d, "; ") + " (make a new kit)"}
}

func comparePart(k *Kit, part, dir string) Check {
	label := partLabel[part]
	kitFiles := k.PartFiles(part)
	var liveFiles map[string][]byte
	if dir != "" {
		if _, err := os.Stat(dir); err == nil {
			got, err := readDir(dir, part)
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
	case len(liveFiles) == 0:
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
