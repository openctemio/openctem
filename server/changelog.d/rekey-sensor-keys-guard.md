### Security: rotating the encryption key no longer silently breaks paired sensors

- The content signing keys every paired sensor pins, and the template signing keys operators copy to sensors, are derived from `APP_ENCRYPTION_KEY` while `APP_CONTENT_SIGNING_KEY` / `APP_TEMPLATE_SIGNING_KEY` are unset, so a rotation used to change them and sensors stopped accepting content packs or custom templates without any warning.
- `rekey -apply` now refuses (exit 4, nothing written) while a sensor that is not revoked holds such a key and its variable is unset or invalid. The message says why and what to do; the dry run lists the same keys without refusing. `-accept-sensor-re-pair` rotates anyway when every listed sensor will be paired again.
- New `rekey -write-signing-keys DIR` writes the values the current key derives into mode-600 files (never printed, no database needed). Set them as `APP_CONTENT_SIGNING_KEY` and `APP_TEMPLATE_SIGNING_KEY` before the rotation: the keys stay the same and sensors notice nothing.
- The rotation runbook lists every key sensors hold, including the sensor pairing key, which still follows the encryption key: paired sensors keep working, but pairing requests in progress start again and `SENSOR_PLATFORM_KEY` must be updated where it is set.
- **Upgrade note:** before your next encryption key rotation, run step 0 of the runbook. No migration.
- Docs: server/docs/deployment/encryption-key-rotation.md
