-- A technology category for operating systems (docs/architecture/asset-technologies.md,
-- "Operating systems"): the system and the kernel an operating system reading names.
-- The check constraint only widens, so every stored row already satisfies it: it is
-- added NOT VALID (no table scan under the lock) and the old one dropped in the same
-- transaction. No data changes.
ALTER TABLE asset_technologies DROP CONSTRAINT chk_asset_technologies_category;
ALTER TABLE asset_technologies ADD CONSTRAINT chk_asset_technologies_category CHECK (category IN (
    'web_server', 'framework', 'language', 'js_library', 'cdn', 'hosting', 'waf',
    'analytics', 'security_header', 'operating_system', 'other'
)) NOT VALID;
