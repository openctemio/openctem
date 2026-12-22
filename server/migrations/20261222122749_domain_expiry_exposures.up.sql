-- Exposure types domain_expiring and domain_expired
-- (docs/architecture/easm-domain-expiry.md): the registration of one of the
-- organization's domains ends soon, or has ended. The list keeps every type
-- the platform knows, so every stored row already satisfies it. NOT VALID
-- keeps the lock short; domain_expiry_exposures_validate validates it.
ALTER TABLE exposure_events DROP CONSTRAINT chk_exposure_events_type;
ALTER TABLE exposure_events ADD CONSTRAINT chk_exposure_events_type CHECK (event_type IN (
    'port_open', 'port_closed', 'service_detected', 'service_changed', 'subdomain_discovered', 'subdomain_removed',
    'certificate_expiring', 'certificate_expired', 'bucket_public', 'bucket_private', 'repo_public', 'repo_private',
    'api_exposed', 'api_removed', 'credential_leaked', 'sensitive_data_exposed', 'misconfiguration', 'dns_change',
    'ssl_issue', 'header_missing', 'identity_mfa_gap', 'identity_stale_principal', 'identity_overprivileged',
    'dangling_cname', 'dangling_ns', 'email_security_weak', 'subdomain_takeover', 'lookalike_domain',
    'web_interface_exposed', 'mcp_server_exposed', 'mail_server_blocklisted', 'third_party_script_added',
    'risky_service_exposed', 'domain_expiring', 'domain_expired', 'custom')) NOT VALID;
