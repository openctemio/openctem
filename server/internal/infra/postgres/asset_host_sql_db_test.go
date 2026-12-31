package postgres

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
)

// hostWithoutShortcut is assetlist.HostSQL without its first branch for plain
// names: every name goes through the regular expressions.
const hostWithoutShortcut = `lower(rtrim(trim(both '[]' from CASE
	WHEN a.name ~ '://' THEN substring(a.name from '://(?:[^@/]*@)?(\[[^\]]+\]|[^/:?#]+)')
	WHEN a.name ~ '^[A-Za-z0-9.-]+#' THEN split_part(a.name, '#', 1)
	WHEN a.name ~ '^\[[^\]]+\]' THEN substring(a.name from '^(\[[^\]]+\])')
	WHEN a.name ~ ':[0-9]{1,5}[:/](tcp|udp|sctp)$' THEN regexp_replace(a.name, ':[0-9]{1,5}[:/](tcp|udp|sctp)$', '')
	WHEN a.name ~ '^[^:/]+:[0-9]+$' THEN split_part(a.name, ':', 1)
	ELSE a.name END), '.'))`

// What is out of scope is decided on the host HostSQL reads from an asset's
// name, so its shortcut for plain names never changes that host: for the
// shapes asset names have, and for 20,000 names made of the characters the
// regular expressions look at. Requires DATABASE_URL.
func TestHostSQL_ShortcutChangesNothing(t *testing.T) {
	db := openSensorDB(t)
	names := []string{
		"", " ", ".", "[", "]", "[]", ":", "://", "a", "A.Example.COM.", "a.example.com..", "a.example.com]", "x[1].example.com",
		"[2001:db8::1]", "[2001:db8::1]:443", "2001:db8::1", "[a.example.com]", "a.example.com:443", "a.example.com:443:tcp", "a.example.com:53/udp",
		"https://user@a.example.com:8443/x?y#z", "https://[2001:db8::1]/", "192.0.2.0/24", "192.0.2.1-192.0.2.9", "github.com/example/api", "a.example.com/x",
		"localhost#10.0.0.6", "Ubuntu#10.0.0.6", "ubuntu#2001:db8::6", "#10.0.0.6",
	}
	parts := []string{"a", "B", "9", "443", ".", ":", "/", "[", "]", "@", "-", "?", "#", " ", "tcp", "udp", "://"}
	r := rand.New(rand.NewPCG(723, 1)) //nolint:gosec // G404: repeatable test input
	for range 20000 {
		var b strings.Builder
		for range 1 + r.IntN(8) {
			b.WriteString(parts[r.IntN(len(parts))])
		}
		names = append(names, b.String())
	}
	// A machine with a generic name and its address has the host of that name
	// (asset.HostOf), so what excludes the name excludes it.
	for _, name := range []string{"localhost#10.0.0.6", "Ubuntu#10.0.0.6", "ubuntu#2001:db8::6"} {
		var host string
		if err := db.QueryRowContext(context.Background(), `SELECT `+assetlist.HostSQL("a")+` FROM (SELECT $1::text AS name) a`, name).Scan(&host); err != nil {
			t.Fatal(err)
		}
		if want := asset.HostOf(name); host != want {
			t.Errorf("%s reads host %q, want %q", name, host, want)
		}
	}
	var differ int
	var sample string
	if err := db.QueryRowContext(context.Background(), fmt.Sprintf(`
		SELECT count(*), COALESCE(string_agg(quote_literal(a.name), ', ') FILTER (WHERE n <= 5), '')
		FROM (SELECT a.name, row_number() OVER () AS n FROM unnest($1::text[]) AS a(name) WHERE %s IS DISTINCT FROM %s) a`,
		assetlist.HostSQL("a"), hostWithoutShortcut), pq.Array(names)).Scan(&differ, &sample); err != nil {
		t.Fatal(err)
	}
	if differ != 0 {
		t.Errorf("%d of %d names read another host, such as %s", differ, len(names), sample)
	}
}
