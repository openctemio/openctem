### Changed: sensor install commands show the real host name and run a pinned image

- The Docker, Compose and Kubernetes install commands now give the sensor this host's name (`--hostname "$(hostname)"`, `SENSOR_HOST_NAME` for Compose, the node name for Kubernetes), so the person approving a new sensor sees the machine it runs on instead of a container id.
- The sensor image in the install commands is pinned by digest (`image:tag@sha256:...`), taken from `versions.yaml` or the signed release feed. `refresh-latest.sh` writes the digest together with `latest`, and `sync-versions.sh --check` fails a first-party product that has none.
- Pairing commands no longer mention "the key above" or a `.env` key, which a pairing install does not have.
- Docs: `server/docs/rfcs/RFC-037-versioning-and-release-train.md` and `server/docs/architecture/sensors.md` describe the `digest` key and the host name. The public docs site renders these commands from the templates at release, so it needs no separate change.
