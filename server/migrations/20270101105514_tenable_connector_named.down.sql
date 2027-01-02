-- The earlier release ignores these fields; drop them so a later upgrade
-- decides again.
UPDATE platform_settings
SET value = value - 'named' - 'named_by' - 'named_at',
    version = version + 1,
    updated_at = now()
WHERE key = 'connector.tenable_sc_bundled'
  AND (value ? 'named');
