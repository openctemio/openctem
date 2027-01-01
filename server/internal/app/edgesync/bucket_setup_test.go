package edgesync

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
)

func parsed(t *testing.T, doc string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(doc), &v); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, doc)
	}
	return v
}

func guide(t *testing.T, name string) any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return parsed(t, string(b))
}

// The generated policy and cleanup rule are the ones of the sensor guide
// (testdata holds the two blocks of its "Bucket policy" section).
func TestBucketSetup_PolicyEqualsTheSensorGuide(t *testing.T) {
	if got := parsed(t, bucketPolicy("openctem-edge", "site1", "111122223333")); !reflect.DeepEqual(got, guide(t, "edge-bucket-policy.json")) {
		t.Errorf("policy differs from the guide: %v", got)
	}
	if got := parsed(t, bucketLifecycle("site1")); !reflect.DeepEqual(got, guide(t, "edge-bucket-lifecycle.json")) {
		t.Errorf("cleanup rule differs from the guide: %v", got)
	}
}

func TestBucketSetup_SettingsFiles(t *testing.T) {
	s, err := NewBucketSetup(BucketSetupRequest{Bucket: "drop-1", Region: "eu-west-1", Endpoint: "https://s3.example.com:9000", Mailbox: "site1"})
	if err != nil {
		t.Fatal(err)
	}
	if s.CreateScript != "" {
		t.Error("a create script for a server that is not AWS")
	}
	relay := parsed(t, "{"+s.RelayEntry+"}").(map[string]any)["site1"].(map[string]any)
	edge := parsed(t, s.EdgeFile).(map[string]any)["mailboxes"].(map[string]any)["edge"].(map[string]any)
	for _, m := range []map[string]any{relay, edge} {
		if m["bucket"] != "drop-1" || m["prefix"] != "edge" || m["endpoint"] != "https://s3.example.com:9000" || m["path_style"] != true {
			t.Errorf("settings: %v", m)
		}
	}
	if edge["access_key_file"] != "/etc/openctem-edge/access_key" || relay["secret_key_file"] != "/etc/openctem/edge/site1_secret_key" {
		t.Errorf("key files: %v %v", relay, edge)
	}
	// The key files are the ones the setup commands of a link write.
	commands, _ := setupCommands(setup{code: "CODE", image: "img", mailbox: "site1", transport: edgelink.TransportBucket})
	var all strings.Builder
	for _, c := range commands {
		all.WriteString(c.Text)
	}
	for _, f := range []any{edge["access_key_file"], edge["secret_key_file"], relay["access_key_file"], relay["secret_key_file"]} {
		if !strings.Contains(all.String(), f.(string)) {
			t.Errorf("no command writes %s", f)
		}
	}
}

func TestBucketSetup_RefusesWhatCouldBreakOut(t *testing.T) {
	ok := BucketSetupRequest{Bucket: "drop-1", Region: "eu-west-1"}
	if _, err := NewBucketSetup(ok); err != nil {
		t.Fatal(err)
	}
	no := false
	for name, change := range map[string]func(*BucketSetupRequest){
		"bucket quote":        func(r *BucketSetupRequest) { r.Bucket = "a';reboot;'" },
		"bucket short":        func(r *BucketSetupRequest) { r.Bucket = "ab" },
		"bucket dots":         func(r *BucketSetupRequest) { r.Bucket = "a..b" },
		"bucket newline":      func(r *BucketSetupRequest) { r.Bucket = "abc\nrm" },
		"region":              func(r *BucketSetupRequest) { r.Region = "$(id)" },
		"not an AWS region":   func(r *BucketSetupRequest) { r.Region = "auto" },
		"China partition":     func(r *BucketSetupRequest) { r.Region = "cn-north-1" },
		"government region":   func(r *BucketSetupRequest) { r.Region = "us-gov-west-1" },
		"isolated region":     func(r *BucketSetupRequest) { r.Region = "us-iso-east-1" },
		"isolated region b":   func(r *BucketSetupRequest) { r.Region = "us-isob-east-1" },
		"isolated region eu":  func(r *BucketSetupRequest) { r.Region = "eu-isoe-west-1" },
		"path style on AWS":   func(r *BucketSetupRequest) { r.PathStyle = &no },
		"mailbox":             func(r *BucketSetupRequest) { r.Mailbox = "a b" },
		"plain http":          func(r *BucketSetupRequest) { r.Endpoint = "http://s3.example.com" },
		"endpoint with user":  func(r *BucketSetupRequest) { r.Endpoint = "https://key:secret@s3.example.com" },
		"endpoint with query": func(r *BucketSetupRequest) { r.Endpoint = "https://s3.example.com?x=1" },
		"endpoint with path":  func(r *BucketSetupRequest) { r.Endpoint = "https://s3.example.com/a" },
		"endpoint with quote": func(r *BucketSetupRequest) { r.Endpoint = "https://s3'.example.com" },
	} {
		in := ok
		change(&in)
		if _, err := NewBucketSetup(in); !errors.Is(err, edgelink.ErrInvalid) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

// The request has no field a key could be sent in.
func TestBucketSetup_RequestHasNoSecretField(t *testing.T) {
	var fields []string
	for _, f := range reflect.VisibleFields(reflect.TypeOf(BucketSetupRequest{})) {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		fields = append(fields, name)
	}
	if got := strings.Join(fields, " "); got != "bucket region endpoint path_style mailbox" {
		t.Errorf("fields: %s", got)
	}
}

// The AWS script is run with a stand-in for the aws program: it makes the
// users, applies the policy with the account filled in, and stops before
// making anything when a user exists.
func TestBucketSetup_AWSScript(t *testing.T) {
	s, err := NewBucketSetup(BucketSetupRequest{Bucket: "drop-1", Region: "eu-west-1"})
	if err != nil {
		t.Fatal(err)
	}
	// The script is a here-document fed to sh: check both shells' syntax.
	_, body, _ := strings.Cut(s.CreateScript, "\n")
	for _, text := range []string{s.CreateScript, strings.TrimSuffix(body, "OPENCTEM_SETUP")} {
		check := exec.CommandContext(context.Background(), "sh", "-n")
		check.Stdin = strings.NewReader(text)
		if out, err := check.CombinedOutput(); err != nil {
			t.Fatalf("not valid shell: %v %s\n%s", err, out, text)
		}
	}
	// head is what head-bucket answers: an HTTP status.
	run := func(userExists, head string) (string, error) {
		dir := t.TempDir()
		fake := `#!/bin/sh
case "$1 $2" in
"sts get-caller-identity") echo 999900001111 ;;
"iam get-user") exit ` + userExists + ` ;;
"s3api head-bucket")
	echo "$1 $2" >> "$FAKE_DIR/calls"
	[ '` + head + `' = 200 ] && exit 0
	echo "An error occurred (` + head + `) when calling the HeadBucket operation" >&2
	exit 254 ;;
"s3api put-bucket-policy") printf '%s' "$6" > "$FAKE_DIR/policy" ;;
esac
echo "$1 $2" >> "$FAKE_DIR/calls"
`
		if err := os.WriteFile(filepath.Join(dir, "aws"), []byte(fake), 0o700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(context.Background(), "sh", "-c", s.CreateScript)
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "FAKE_DIR=" + dir}
		out, err := cmd.CombinedOutput()
		calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
		if err == nil {
			policy, readErr := os.ReadFile(filepath.Join(dir, "policy"))
			if readErr != nil {
				t.Fatalf("no policy applied: %s", out)
			}
			want := parsed(t, bucketPolicy("drop-1", "edge", "999900001111"))
			if !reflect.DeepEqual(parsed(t, string(policy)), want) {
				t.Errorf("applied policy: %s", policy)
			}
		}
		return string(calls), err
	}
	calls, err := run("1", "404")
	if err != nil {
		t.Fatalf("script failed: %v %s", err, calls)
	}
	for _, c := range []string{"s3api create-bucket", "s3api put-public-access-block", "iam create-user", "s3api put-bucket-lifecycle-configuration", "iam create-access-key"} {
		if !strings.Contains(calls, c) {
			t.Errorf("no %s call: %s", c, calls)
		}
	}
	calls, err = run("0", "404")
	if err == nil || strings.Contains(calls, "create") {
		t.Errorf("with an existing user: err %v, calls %s", err, calls)
	}
	// A bucket that is there, or that cannot be told apart from one, is left
	// alone: nothing is made, no user either, no rule is overwritten.
	for _, head := range []string{"200", "403", "301", "500"} {
		calls, err = run("1", head)
		if err == nil || strings.Contains(calls, "create") || strings.Contains(calls, "put-") {
			t.Errorf("head-bucket %s: err %v, calls %s", head, err, calls)
		}
	}
}
