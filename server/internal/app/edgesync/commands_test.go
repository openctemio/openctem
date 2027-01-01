package edgesync

// The commands the console hands out to set an edge up, and what approving
// one takes.

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// dockerRun splits the command that starts the edge into the line of its
// `docker run -d` and the here-document it reads.
func dockerRun(t *testing.T, cmd string) (line, stdin string) {
	t.Helper()
	i := strings.Index(cmd, "docker run -d ")
	if i < 0 {
		t.Fatalf("no detached docker run in:\n%s", cmd)
	}
	line, stdin, ok := strings.Cut(cmd[i:], "\n")
	if !ok {
		t.Fatalf("no here-document after docker run:\n%s", cmd)
	}
	return line, stdin
}

// assertRunsEdge checks what the released sensor needs to start as an edge.
func assertRunsEdge(t *testing.T, cmd, code string) {
	t.Helper()
	line, stdin := dockerRun(t, cmd)
	if !strings.HasSuffix(line, " edge run <<'EOF'") {
		t.Errorf("the edge is not started with `edge run`: %s", line)
	}
	for _, want := range []string{
		" --tmpfs /tmp ",          // the tools write their settings there
		" --read-only ",           //
		" --cap-drop ALL ",        //
		" --env-file /dev/stdin ", // the pairing code arrives on standard input
		" -e SENSOR_EDGE_MAILBOX=",
		" --security-opt seccomp=openctem-edge-seccomp.json ",
		" -v openctem-edge:/var/lib/openctem ",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("the start command lacks %q: %s", want, line)
		}
	}
	// The profile comes from the same pinned image, before the edge starts.
	if !strings.Contains(cmd, " seccomp-profile > openctem-edge-seccomp.json &&\n") {
		t.Errorf("no step writes the seccomp profile from the image:\n%s", cmd)
	}
	if stdin != "SENSOR_EDGE_PAIR_CODE="+code+"\nEOF" {
		t.Errorf("standard input: %q", stdin)
	}
	if strings.Count(cmd, code) != 1 || strings.Contains(line, code) {
		t.Errorf("the pairing code is on a command line:\n%s", cmd)
	}
}

func (r *rig) createWith(transport string, allowed ...string) (*CreateResult, error) {
	return r.svc.Create(context.Background(), CreateInput{TenantID: r.tenant, Name: "edge $(id) '; reboot", Mailbox: "bucket-a",
		RelaySensorID: r.relay.ID.String(), Transport: transport, AllowedAddresses: allowed}, auditapp.AuditContext{})
}

func commandsOf(res *CreateResult, host string) string {
	var b strings.Builder
	for _, c := range res.Commands {
		if c.Host == host {
			b.WriteString(c.Title + "\n" + c.Text + "\n")
		}
	}
	return b.String()
}

// Each transport gets the commands of both hosts, and every one starts the
// edge the way the released sensor needs.
func TestInstallCommand_RunsEdge(t *testing.T) {
	for _, tc := range []struct {
		transport  string
		allowed    []string
		edge       []string
		relay      []string
		mailboxEnv string
	}{
		{transport: "", mailboxEnv: "SENSOR_EDGE_MAILBOX=/etc/openctem-edge/mailbox.json",
			edge:  []string{" -v /etc/openctem-edge:/etc/openctem-edge:ro ", "stty -echo", `"type":"s3"`, `"path_style":true`},
			relay: []string{`"bucket-a": {"type":"s3"`, "stty -echo", `"path_style":true`}},
		{transport: "folder", mailboxEnv: "SENSOR_EDGE_MAILBOX=dir:/srv/mailbox",
			edge:  []string{" -v /srv/openctem-edge/folder:/srv/mailbox "},
			relay: []string{`"bucket-a": {"type":"dir","path":"/srv/mailbox"}`}},
		{transport: "tunnel", mailboxEnv: "SENSOR_EDGE_MAILBOX=outbox:/srv/outbox",
			edge: []string{"--network host", "-outbox init --tls-key-file", "--client-pin 'PASTE_RELAY_PIN'",
				" -e SENSOR_EDGE_INBOX=/srv/inbox "},
			relay: []string{" edge relay-key", `"url":"https://10.77.0.1:8443"`}},
		{transport: "public", allowed: []string{"198.51.100.7", "203.0.113.64/26"},
			mailboxEnv: "SENSOR_EDGE_MAILBOX=outbox:/srv/outbox",
			edge: []string{"-p 443:8443", " --public --allow-from 198.51.100.7/32 --allow-from 203.0.113.64/26",
				"--client-pin 'PASTE_RELAY_PIN'"},
			relay: []string{" edge relay-key", `"type":"outbox"`}},
	} {
		t.Run(tc.transport, func(t *testing.T) {
			r := newRig(t)
			res, err := r.createWith(tc.transport, tc.allowed...)
			if err != nil {
				t.Fatal(err)
			}
			assertRunsEdge(t, res.InstallCommand, res.PairingCode)
			if !strings.Contains(res.InstallCommand, tc.mailboxEnv+" ") {
				t.Errorf("mailbox setting:\n%s", res.InstallCommand)
			}
			edge, relay := commandsOf(res, HostEdge), commandsOf(res, HostRelay)
			// The outside sensor has its own folder and never gets the
			// ordinary sensor's.
			if regexp.MustCompile(`(-v |source=|src=)['"]?/etc/openctem(/|:|,|['"\s])`).MatchString(edge) {
				t.Errorf("the edge host mounts /etc/openctem:\n%s", edge)
			}
			for _, want := range tc.edge {
				if !strings.Contains(edge, want) {
					t.Errorf("edge host steps lack %q:\n%s", want, edge)
				}
			}
			for _, want := range tc.relay {
				if !strings.Contains(relay, want) {
					t.Errorf("relay host steps lack %q:\n%s", want, relay)
				}
			}
			if !strings.Contains(edge, res.InstallCommand) || strings.Count(edge+relay, res.PairingCode) != 1 {
				t.Error("the start command is not one of the edge host's steps, or the code is repeated")
			}
			// The link's name is free text: it goes into no command.
			if strings.Contains(edge+relay, "reboot") {
				t.Errorf("a command carries the link name:\n%s", edge+relay)
			}
			want := tc.transport
			if want == "" {
				want = "bucket"
			}
			if res.Link.Transport != want {
				t.Errorf("transport %q, want %q", res.Link.Transport, want)
			}
		})
	}
}

func TestCreate_TransportAndAllowedAddresses(t *testing.T) {
	r := newRig(t)
	for _, tc := range []struct {
		transport string
		allowed   []string
	}{
		{transport: "ftp"},
		{transport: "public"},
		{transport: "public", allowed: []string{"0.0.0.0/0"}},
		{transport: "public", allowed: []string{"::/0"}},
		{transport: "public", allowed: []string{"198.51.100.7; reboot"}},
		{transport: "public", allowed: []string{"relay.example.com"}},
		{transport: "public", allowed: []string{"fe80::1%eth0 --x"}},
		{transport: "public", allowed: strings.Split(strings.Repeat("198.51.100.7,", 17), ",")[:17]},
		{transport: "bucket", allowed: []string{"198.51.100.7"}},
	} {
		if _, err := r.createWith(tc.transport, tc.allowed...); !errors.Is(err, ErrTransport) {
			t.Errorf("%s %v accepted: %v", tc.transport, tc.allowed, err)
		}
	}
}

// A mailbox name the relay sensor would refuse is refused here.
func TestCreate_MailboxNameTheRelayReads(t *testing.T) {
	r := newRig(t)
	_, err := r.svc.Create(context.Background(), CreateInput{TenantID: r.tenant, Name: "n", Mailbox: "bucket.a",
		RelaySensorID: r.relay.ID.String()}, auditapp.AuditContext{})
	if !errors.Is(err, edgelink.ErrInvalid) {
		t.Fatalf("a name with a dot: %v", err)
	}
}

func TestRelays(t *testing.T) {
	r := newRig(t)
	noTool := newRelay(t, r.tenant, r.grants, "collector:"+ToolName)
	noTool.Name, noTool.Reported = "no-tool", sensordom.CapabilityReport{}
	noGrant := newRelay(t, r.tenant, r.grants, "")
	noGrant.Name, noGrant.Status = "disabled", sensordom.SensorStatusDisabled
	revoked := newRelay(t, r.tenant, r.grants, "collector:"+ToolName)
	revoked.Status = sensordom.SensorStatusRevoked
	other := newRelay(t, shared.NewID(), r.grants, "collector:"+ToolName)
	for _, sn := range []*sensordom.Sensor{noTool, noGrant, revoked, other} {
		r.sensors[sn.ID] = sn
	}
	got, err := r.svc.Relays(context.Background(), r.tenant)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	if len(got) != 3 || !got[0].Usable || got[0].SensorID != r.relay.ID.String() {
		t.Fatalf("relays: %s", b)
	}
	if got[1].Name != "disabled" || strings.Join(got[1].Missing, ",") != "not_active,no_grant" ||
		got[2].Name != "no-tool" || strings.Join(got[2].Missing, ",") != "no_tool" {
		t.Fatalf("what is missing: %s", b)
	}
}

// awaiting returns a link whose edge said hello and waits for a person.
func (r *rig) awaiting() (*edgelink.Link, *edge) {
	r.t.Helper()
	res, l := r.create()
	e := newEdge(r.t, res.PairingCode, l.OfferObject)
	l = r.finish(l, r.sync(l), []string{"created"}, edgelink.Object{Kind: edgelink.ObjectHello, Seq: 1, Data: e.hello()})
	if l.Status != edgelink.StatusAwaitingApproval {
		r.t.Fatalf("status %s", l.Status)
	}
	return l, e
}

// wrongCheck is twelve digits that are not the edge's.
func wrongCheck(right string) string {
	if strings.HasPrefix(right, "0") {
		return "1111-1111-1111"
	}
	return "0000-0000-0000"
}

// The console does not show the check: a person reads it on the edge host,
// so the platform must not hand it to whoever is asked to type it.
func TestView_HasNoCheck(t *testing.T) {
	r := newRig(t)
	l, e := r.awaiting()
	v, err := r.svc.Get(context.Background(), r.tenant, l.ID)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := r.svc.List(context.Background(), r.tenant)
	for _, x := range []any{v, list} {
		b, _ := json.Marshal(x)
		if strings.Contains(string(b), `"check"`) || strings.Contains(string(b), e.check()) ||
			strings.Contains(string(b), normalizeCheck(e.check())) {
			t.Errorf("the view carries the check: %s", b)
		}
	}
	// Typing the digits read on the edge host still finishes the pairing.
	if _, err := r.svc.Approve(context.Background(), r.tenant, l.ID, e.check(), nil, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	if got := r.link(l.ID.String()); got.Status != edgelink.StatusActive {
		t.Fatalf("status %s", got.Status)
	}
}

func (r *rig) refusals() int {
	n := 0
	for _, a := range r.audit.actions {
		if a == "edge_link.approve_refused" {
			n++
		}
	}
	return n
}

func TestApprove_FiveWrongTriesEnds(t *testing.T) {
	r := newRig(t)
	l, e := r.awaiting()
	approve := func(check string) error {
		_, err := r.svc.Approve(context.Background(), r.tenant, l.ID, check, nil, auditapp.AuditContext{})
		return err
	}
	for i := 1; i <= 4; i++ {
		if err := approve(wrongCheck(e.check())); !errors.Is(err, edgelink.ErrCheckMismatch) {
			t.Fatalf("try %d: %v", i, err)
		}
		if got := r.link(l.ID.String()); got.Status != edgelink.StatusAwaitingApproval {
			t.Fatalf("try %d ended the pairing: %s", i, got.Status)
		}
	}
	if err := approve(wrongCheck(e.check())); !errors.Is(err, edgelink.ErrTooManyTries) {
		t.Fatalf("fifth wrong try: %v", err)
	}
	got := r.link(l.ID.String())
	if got.Status != edgelink.StatusFailed || got.SignSeedEnc != "" || got.DecryptKeyEnc != "" || got.NextSyncAt != nil {
		t.Fatalf("after five wrong tries: %s, keys kept %v", got.Status, got.SignSeedEnc != "")
	}
	if err := approve(e.check()); !errors.Is(err, edgelink.ErrState) {
		t.Fatalf("the right check after the pairing ended: %v", err)
	}
	if r.refusals() != 5 {
		t.Errorf("%d refused tries audited, want 5", r.refusals())
	}
}

// Parallel guesses are each counted: no more than five get an answer.
func TestApprove_ParallelWrongTriesAreCounted(t *testing.T) {
	r := newRig(t)
	l, e := r.awaiting()
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		answered int
		start    = make(chan struct{})
	)
	for range 40 {
		wg.Go(func() {
			<-start
			_, err := r.svc.Approve(context.Background(), r.tenant, l.ID, wrongCheck(e.check()), nil, auditapp.AuditContext{})
			if err == nil {
				t.Error("a wrong check was accepted")
			}
			if errors.Is(err, edgelink.ErrCheckMismatch) {
				mu.Lock()
				answered++
				mu.Unlock()
			}
		})
	}
	close(start)
	wg.Wait()
	if answered > 5 {
		t.Fatalf("%d guesses were told they are wrong, more than the five allowed", answered)
	}
	// Whatever is left of the five is used up one by one.
	for range 5 {
		_, _ = r.svc.Approve(context.Background(), r.tenant, l.ID, wrongCheck(e.check()), nil, auditapp.AuditContext{})
	}
	if got := r.link(l.ID.String()); got.Status != edgelink.StatusFailed {
		t.Fatalf("status %s", got.Status)
	}
}
