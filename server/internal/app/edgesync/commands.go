package edgesync

// The commands that set an edge up: on the relay host and on the edge host,
// for the released sensor and outbox images (the sensor repository's
// docs/EDGE.md is the long form).
//
// Nothing secret is in them except the pairing code, which the edge reads on
// standard input: it is on no command line and in no process list. Bucket
// keys are typed on the hosts at a prompt. The only text a caller controls is
// the mailbox name (edgelink.ValidMailbox) and the allowed ranges (parsed and
// printed again), so nothing in a command can break out of the shell.

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
)

// Hosts a setup command runs on.
const (
	HostRelay = "relay"
	HostEdge  = "edge"
)

// SetupCommand is one step of setting an edge up.
type SetupCommand struct {
	// Host is where it runs: the relay sensor's host or the edge host.
	Host string `json:"host"`
	// Title says what it does and what to change first.
	Title string `json:"title"`
	// Text is the command, or the entry to add to a file.
	Text string `json:"text"`
}

// cleanAllowed parses the source ranges of a public outbox; only the public
// transport has them, and needs at least one.
func cleanAllowed(t edgelink.Transport, in []string) ([]netip.Prefix, error) {
	if t != edgelink.TransportPublic {
		if len(in) != 0 {
			return nil, fmt.Errorf("%w: only the public transport takes allowed addresses", ErrTransport)
		}
		return nil, nil
	}
	if len(in) == 0 || len(in) > edgelink.MaxAllowedAddresses {
		return nil, fmt.Errorf("%w: give 1 to %d allowed addresses", ErrTransport, edgelink.MaxAllowedAddresses)
	}
	out := make([]netip.Prefix, 0, len(in))
	for _, a := range in {
		a = strings.TrimSpace(a)
		p, err := netip.ParsePrefix(a)
		if err != nil {
			ip, ipErr := netip.ParseAddr(a)
			if ipErr != nil || ip.Zone() != "" {
				return nil, fmt.Errorf("%w: an allowed address is not an address or a CIDR range", ErrTransport)
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%w: an allowed range covers every address", ErrTransport)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

type setup struct {
	code, image, mailbox string
	transport            edgelink.Transport
	allowed              []netip.Prefix
}

const (
	edgeSettings  = "/etc/openctem-edge"   // the edge host's mailbox file and bucket keys
	edgeFolders   = "/srv/openctem-edge"   // outbox, inbox or shared folder
	outboxKeys    = "/srv/openctem-outbox" // the outbox's TLS key
	relaySettings = "/etc/openctem/edge"   // the relay host's mailbox file and bucket keys
	relayKeyFile  = "/var/lib/openctem/state/edge-outbox.key"
	// relayDataVolume sets V to the data volume the relay sensor reads: a
	// sensor installed to bring in outside results has one of its own.
	relayDataVolume = "V=openctem-bring-in-data; docker volume inspect \"$V\" >/dev/null 2>&1 || V=openctem-sensor-data"
	// hardened is what every container here runs with.
	hardened = "--read-only --cap-drop ALL --security-opt no-new-privileges"
)

// setupCommands returns the steps for one transport, relay steps first where
// they do not depend on the edge host, and the command that starts the edge.
func setupCommands(in setup) ([]SetupCommand, string) {
	var out []SetupCommand
	add := func(host, title, text string) { out = append(out, SetupCommand{Host: host, Title: title, Text: text}) }
	relayEntry := func(entry, note string) {
		add(HostRelay, "Add this mailbox to the relay sensor's mailbox file (SENSOR_EDGE_MAILBOXES; mode 0600, owner 999) unless it is there, "+note+
			"then restart the relay sensor.", fmt.Sprintf("%q: %s", in.mailbox, entry))
	}
	var mounts, env string

	switch in.transport {
	case edgelink.TransportBucket:
		ak, sk := relaySettings+"/"+in.mailbox+"_access_key", relaySettings+"/"+in.mailbox+"_secret_key"
		add(HostRelay, "Store the bucket keys of the relay side (typed at a prompt, never on a command line).",
			promptKeys(relaySettings, ak, sk))
		relayEntry(fmt.Sprintf(`{"type":"s3","endpoint":"https://<endpoint>","region":"<region>","bucket":"<bucket>","prefix":"edge","access_key_file":%q,"secret_key_file":%q}`, ak, sk),
			"with your bucket in place of the <...> parts (add \"path_style\":true for a server that names buckets in the path, as most self-hosted ones do), ")
		add(HostEdge, "Describe the bucket: put your endpoint, region and bucket name in place of the <...> parts, and add \"path_style\":true "+
			"for a server that names buckets in the path (most self-hosted ones do). An existing file is kept.",
			"sudo install -d -o 999 -g 999 -m 0700 "+edgeSettings+" &&\n"+
				"sudo sh -c 'umask 077; set -C; cat > "+edgeSettings+"/mailbox.json && chown 999:999 "+edgeSettings+"/mailbox.json' <<'EOF'\n"+
				`{"mailboxes":{"edge":{"type":"s3","endpoint":"https://<endpoint>","region":"<region>","bucket":"<bucket>","prefix":"edge",`+
				`"access_key_file":"`+edgeSettings+`/access_key","secret_key_file":"`+edgeSettings+`/secret_key"}}}`+"\nEOF")
		add(HostEdge, "Store the bucket keys of the edge side (typed at a prompt).",
			promptKeys(edgeSettings, edgeSettings+"/access_key", edgeSettings+"/secret_key"))
		mounts = "-v " + edgeSettings + ":" + edgeSettings + ":ro"
		env = "-e SENSOR_EDGE_MAILBOX=" + edgeSettings + "/mailbox.json"

	case edgelink.TransportFolder:
		relayEntry(`{"type":"dir","path":"/srv/mailbox"}`,
			"mount the shared folder into the relay sensor at /srv/mailbox (it runs as user 999), ")
		add(HostEdge, "Create the folder both sides use (a shared or carried disk).",
			"sudo install -d -o 999 -g 999 -m 0700 "+edgeFolders+"/folder")
		mounts = "-v " + edgeFolders + "/folder:/srv/mailbox"
		env = "-e SENSOR_EDGE_MAILBOX=dir:/srv/mailbox"

	case edgelink.TransportTunnel, edgelink.TransportPublic:
		outboxImage := outboxImageOf(in.image)
		add(HostRelay, "Create the relay's outbox key and note the pin it prints. It goes into the data volume of the sensor "+
			"installed to bring in outside results when this host has one, else into the ordinary sensor's.",
			relayDataVolume+"\ndocker run --rm --network none "+hardened+` -v "$V":/var/lib/openctem `+in.image+" edge relay-key")
		add(HostEdge, "Create the folders and the outbox's TLS key, and note the certificate it prints.",
			"sudo install -d -o 999 -g 999 -m 0700 "+edgeFolders+" "+edgeFolders+"/outbox "+edgeFolders+"/inbox "+outboxKeys+" &&\n"+
				"docker run --rm --network none "+hardened+" -v "+outboxKeys+":/etc/openctem-outbox "+outboxImage+
				" init --tls-key-file /etc/openctem-outbox/tls.key")
		network, listen, url := "--network host", "", "https://10.77.0.1:8443"
		title := "Start the outbox on the tunnel address 10.77.0.1:8443 (set the tunnel up first; add --listen for another address). Replace PASTE_RELAY_PIN with the relay's pin."
		if in.transport == edgelink.TransportPublic {
			network, listen, url = "-p 443:8443", " --listen 0.0.0.0:8443 --public", "https://<edge host address>"
			for _, p := range in.allowed {
				listen += " --allow-from " + p.String()
			}
			title = "Start the outbox on port 443 for the allowed addresses only. Replace PASTE_RELAY_PIN with the relay's pin. " +
				"Docker's proxy may show its own gateway as the source, which is refused: then use host networking and the host's firewall."
		}
		add(HostEdge, title,
			"docker run -d --name openctem-outbox --restart unless-stopped "+network+" "+hardened+
				" -v "+outboxKeys+":/etc/openctem-outbox:ro -v "+edgeFolders+"/outbox:/srv/outbox:ro -v "+edgeFolders+"/inbox:/srv/inbox "+
				outboxImage+" --outbox-dir /srv/outbox --inbox-dir /srv/inbox --tls-key-file /etc/openctem-outbox/tls.key"+
				" --client-pin 'PASTE_RELAY_PIN'"+listen)
		relayEntry(fmt.Sprintf(`{"type":"outbox","url":%q,"key_file":%q,"server_cert":"<certificate printed by the outbox init>"}`, url, relayKeyFile),
			"with the certificate in place of the <...> part, ")
		mounts = "-v " + edgeFolders + "/outbox:/srv/outbox -v " + edgeFolders + "/inbox:/srv/inbox:ro"
		env = "-e SENSOR_EDGE_MAILBOX=outbox:/srv/outbox -e SENSOR_EDGE_INBOX=/srv/inbox"
	}

	start := startEdge(in.image, mounts, env, in.code)
	add(HostEdge, "Start the edge. It prints a 12 digit check (docker logs openctem-edge): type it in the platform within 24 hours. "+
		"To pair this host again first run: docker rm -f openctem-edge && docker volume rm openctem-edge.", start)
	return out, start
}

// startEdge writes the released sensor's seccomp profile out of the same
// pinned image (without it the edge's tool sandbox refuses active checks),
// then starts the edge. The pairing code is a here-document read as an env
// file.
func startEdge(image, mounts, env, code string) string {
	const profile = "openctem-edge-seccomp.json"
	return "docker run --rm --network none " + hardened + " " + image + " seccomp-profile > " + profile + " &&\n" +
		"docker run -d --name openctem-edge --restart unless-stopped " + hardened + " --tmpfs /tmp" +
		" --security-opt seccomp=" + profile + " -v openctem-edge:/var/lib/openctem " + mounts + " " + env +
		" --env-file /dev/stdin " + image + " edge run <<'EOF'\nSENSOR_EDGE_PAIR_CODE=" + code + "\nEOF"
}

// promptKeys stores the two bucket keys in files only the sensor's user can
// read. They are read from the terminal, so they are in no argument list and
// no shell history.
func promptKeys(dir, accessFile, secretFile string) string {
	return "sudo install -d -o 999 -g 999 -m 0700 " + dir + " &&\n" +
		`sudo sh -c 'umask 077; trap "stty echo" EXIT INT; stty -echo; ` +
		`printf "Bucket access key: " >&2; IFS= read -r a; echo >&2; printf "Bucket secret key: " >&2; IFS= read -r s; echo >&2; ` +
		`printf %s "$a" > ` + accessFile + `; printf %s "$s" > ` + secretFile + `; ` +
		`chown 999:999 ` + accessFile + " " + secretFile + `'`
}

// outboxImageOf names the outbox image of a sensor image: the same release's
// "-outbox" tag. The release publishes no digest for it, so it is not pinned
// by one.
func outboxImageOf(image string) string {
	ref, _, _ := strings.Cut(image, "@")
	return ref + "-outbox"
}
