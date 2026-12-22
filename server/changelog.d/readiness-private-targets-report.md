### Fixed: sensor readiness shows whether the host allows private networks

- The readiness list said "The sensor does not report this yet" for every sensor without a local policy, although current sensors report it. It now shows allowed or refused, with the host's fix when refused. Only an older sensor that reports nothing stays unknown.
- Docs: server/docs/architecture/sensor-readiness.md
