-- Operating system technologies go back to other before the narrower check returns.
UPDATE asset_technologies SET category = 'other', updated_at = now() WHERE category = 'operating_system';
ALTER TABLE asset_technologies DROP CONSTRAINT chk_asset_technologies_category;
ALTER TABLE asset_technologies ADD CONSTRAINT chk_asset_technologies_category CHECK (category IN (
    'web_server', 'framework', 'language', 'js_library', 'cdn', 'hosting', 'waf',
    'analytics', 'security_header', 'other'
)) NOT VALID;
