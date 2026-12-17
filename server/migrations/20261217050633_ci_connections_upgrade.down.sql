-- ci_connections_upgrade (down)
--
-- No-op on purpose: after the up, a connection whose protected-only switch it
-- turned off, or that it set to accept new projects, cannot be told apart
-- from one an administrator set that way, so putting the old values back
-- would override deliberate choices. The rules stay as they are; an
-- administrator turns "Protected branches and tags only" or "Hold new
-- projects until an administrator approves them" on again in the
-- connection's form if wanted.
SELECT 1;
