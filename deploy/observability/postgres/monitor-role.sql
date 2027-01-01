-- Least-privilege login role for the Postgres metrics exporter
-- (server/docs/operations/monitoring.md, "Postgres exporter role").
--
-- pg_monitor reads the statistics views and settings only: it cannot read
-- or change any table. The postgres-monitor-role service of
-- deploy/observability/docker-compose.yml runs it on every `up` with the
-- password from OBS_PG_MONITOR_PASSWORD. By hand (as a superuser: the
-- settings below and NOSUPERUSER need one):
--
--   docker compose exec -T postgres psql -U openctem -d openctem \
--     -v pw="$OBS_PG_MONITOR_PASSWORD" -f - < deploy/observability/postgres/monitor-role.sql
--
-- Idempotent: re-running it creates the role only when missing and otherwise
-- just resets the password and attributes.

-- Keep the password out of the server log, also when a command fails, and keep
-- this session's commands out of statement statistics: pg_stat_statements
-- records a role command as written.
SET log_statement = 'none';
SET log_min_duration_statement = -1;
SET pg_stat_statements.track_utility = off;
SET log_min_error_statement = 'panic';

SELECT format('CREATE ROLE openctem_monitor LOGIN PASSWORD %L', :'pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openctem_monitor')
\gexec

SELECT format('ALTER ROLE openctem_monitor WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 3', :'pw')
\gexec

GRANT pg_monitor TO openctem_monitor;

-- With the least-privilege roles (server/deploy/postgres/least-privilege-roles.sql)
-- PUBLIC cannot connect to the database: grant CONNECT explicitly (and only that).
SELECT format('GRANT CONNECT ON DATABASE %I TO openctem_monitor', current_database())
\gexec
