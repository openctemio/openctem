package main

import (
	"context"
	"database/sql"
	"time"
)

// tenableConnectorLimit bounds the count of tenableConnectorNotice.
const tenableConnectorLimit = 10 * time.Second

// tenableConnectorSQL counts the connections placed on "This platform" and
// says whether the one organization they can belong to is the installation's
// only one, while no organization has been named yet.
const tenableConnectorSQL = `WITH orgs AS (
		SELECT id::text AS id FROM public.tenants WHERE id <> '00000000-0000-0000-0000-000000000000'
	), undecided AS (
		SELECT value FROM public.platform_settings
		WHERE key = 'connector.tenable_sc_bundled' AND NOT (value ? 'named') AND NOT (value ? 'named_by')
	)
	SELECT
		(SELECT count(*) FROM public.integrations
			WHERE provider = 'tenable' AND lower(btrim(config ->> 'placement')) = 'platform'),
		(SELECT count(*) = 1 FROM orgs)
			AND EXISTS (SELECT 1 FROM undecided u JOIN orgs o ON o.id = u.value ->> 'tenant_id'),
		EXISTS (SELECT 1 FROM public.platform_settings
			WHERE key = 'connector.tenable_sc_bundled' AND (value ? 'named' OR value ? 'named_by'))`

// tenableConnectorNotice says, before the upgrade that makes "This platform"
// serve one named organization, how many connections are placed on it and
// whether they keep running. It reads only, never fails the upgrade and is
// silent once an organization was named or when no connection is placed there.
func tenableConnectorNotice(ctx context.Context, db *sql.DB, limit time.Duration, logf func(string, ...any)) {
	var known bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.integrations') IS NOT NULL
			AND to_regclass('public.platform_settings') IS NOT NULL
			AND to_regclass('public.tenants') IS NOT NULL`).Scan(&known); err != nil || !known {
		return // nothing to count, or a broken connection: the migration's own error
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var (
		n              int64
		keeps, decided bool
	)
	if err := db.QueryRowContext(ctx, tenableConnectorSQL).Scan(&n, &keeps, &decided); err != nil {
		logf("Tenable.sc on this platform: its connections could not be counted beforehand; the upgrade goes on")
		return
	}
	switch {
	case decided || n == 0:
	case keeps:
		logf("Tenable.sc on this platform: %d connections are placed on it; they keep running for the one organization", n)
	default:
		logf("Tenable.sc on this platform: %d connections are placed on it; they do not run until a platform owner chooses the one organization in the admin console, platform sensors", n)
	}
}
