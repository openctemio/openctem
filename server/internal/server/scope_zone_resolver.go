package server

import (
	"bufio"
	"context"
	"net"
	"os"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/domain/scanzone"
)

// hostsFile is the platform host's static name table.
const hostsFile = "/etc/hosts"

// zoneResolver is the resolver the platform resolves tenant-chosen host
// names with (scan-zone routing, the shared-sensor check, the ingest name
// probe): the platform's own for "system", else one that asks only the
// given recursive resolver (host[:port], port 53 by default). Either way it
// is wrapped by scanzone.PlatformResolver, so the platform never answers
// from its own namespace (service names of its container network, its
// hosts file, its search domains, special-use names).
func zoneResolver(spec string) scanzone.Resolver {
	return scanzone.PlatformResolver(baseZoneResolver(spec), hostsFileNames(hostsFile))
}

func baseZoneResolver(spec string) *net.Resolver {
	if spec == "" || spec == config.ScanZoneResolverSystem {
		return net.DefaultResolver
	}
	server := spec
	if _, _, err := net.SplitHostPort(spec); err != nil {
		server = net.JoinHostPort(spec, "53")
	}
	d := &net.Dialer{Timeout: 3 * time.Second}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, server)
		},
	}
}

// hostsFileNames are the names a hosts file maps (nothing when it cannot be
// read). Read once at start: the container runtime writes it before.
func hostsFileNames(path string) []string {
	f, err := os.Open(path) //nolint:gosec // fixed system path
	if err != nil {
		return nil
	}
	defer f.Close()
	var names []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		names = append(names, fields[1:]...)
	}
	return names
}
