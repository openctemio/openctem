-- Without its extra headers a request could reach another receiver behind the same
-- address: such a connection is turned off.
UPDATE tenant_ai_settings SET source = 'off', provider = '', base_url = '', key_enc = NULL, key_last4 = ''
 WHERE headers_enc IS NOT NULL;

ALTER TABLE tenant_ai_settings
    DROP COLUMN IF EXISTS headers_enc,
    DROP COLUMN IF EXISTS header_names;
