### Changed: a leaked secret shows the lines around it, with the value hidden

- **Up to 5 lines above and 5 below a leaked secret are now sent with the finding**, once the CI scanner or the sensor
  is updated too. Secrets are hidden before anything leaves the machine, and hidden again when the platform receives
  it. To switch it off, set `OPENCTEM_CODE_SNIPPETS=false` in the CI job or `SENSOR_CODE_SNIPPETS=false` on the sensor.
- A random value without a name, a plain word, or something that reads as a variable may stay visible in those lines.
- The finding page keeps the name beside a hidden value, marks a private key as `[hidden, 24 lines]` with the real line
  numbers around it, and says why when there are no lines.
- The Secret section shows the length, the lines of a key, whether it has a passphrase, and whether the value is a
  placeholder, when the scanner knows. The API returns them as `secret_facts`.
- Other code in the finding, such as data flow steps and stack frames, has its secrets hidden the same way.
- The match and the lines never go to an AI model, the assistant, a ticket, an export, a notification or a log.
- Docs: server/docs/architecture/secret-scanning.md (specification: server/docs/specs/secret-finding-lines.md)
