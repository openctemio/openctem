-- An administrator's answer (source console) stays.
DELETE FROM platform_settings WHERE key = 'auth.organization_setup' AND source = 'migration';
