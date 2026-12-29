### Fixed: an upgrade that is stopped right after a step began can in most cases be run again

- Stopping the migrations (Ctrl-C, `docker compose stop`) in the first second of a migration file marked the database as "dirty", although PostgreSQL had undone the file. The next upgrade and the server then refused to start until someone ran `openctem-migrate force`. The mark now goes when PostgreSQL answers that it canceled the file and the file is one transaction. Files that commit in steps and index builds behave as before.
- Docs: none (the recovery steps in `server/docs/deployment/safe-deploy-and-migrations.md` stay the same)
