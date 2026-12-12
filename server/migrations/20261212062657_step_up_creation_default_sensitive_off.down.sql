-- step_up_creation_default_sensitive_off (down)
--
-- No-op on purpose: after the up, an organization whose sensitive rule it
-- turned off cannot be told apart from one whose owner set it off, so
-- putting "once per hour" back would override deliberate choices. The
-- policy stays as it is; an owner sets the sensitive tier again in
-- Settings > Security > Authentication if wanted.
SELECT 1;
