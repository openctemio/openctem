### Changed: an open sensor approval follows a sensor that asked again

- When a sensor waiting for approval starts again with the same token, the open approval dialog shows its new fingerprints and says "The sensor asked again. Check the new code." The fingerprint picked before and the typed password or code are cleared; the name and the other choices stay. A request that would do something else, such as replace another sensor, is reviewed from the start.
- Approving or rejecting the replaced request in that moment does the same.
- Docs: server/docs/architecture/sensor-pairing.md
