-- A connection that needs its authority then refuses the certificate and sends nothing.
ALTER TABLE tenant_ai_settings DROP COLUMN IF EXISTS ca_pem;
