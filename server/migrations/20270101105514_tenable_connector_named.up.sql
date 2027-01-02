-- "This platform" serves the one organization it is named for. An
-- installation with exactly one organization, the one that used the connector,
-- keeps running: name it. With several, nobody is named; the stored
-- organization stays as the one that used it before. Idempotent.
-- lock-ok(dml): at most one row, found by its key
UPDATE platform_settings
SET value = value || jsonb_build_object(
        'named', true,
        'named_at', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
    version = version + 1,
    updated_at = now()
WHERE key = 'connector.tenable_sc_bundled'
  AND NOT (value ? 'named')
  AND (SELECT count(*) FROM tenants WHERE id <> '00000000-0000-0000-0000-000000000000') = 1
  AND value ->> 'tenant_id' = (SELECT id::text FROM tenants WHERE id <> '00000000-0000-0000-0000-000000000000');
