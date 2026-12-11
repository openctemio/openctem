### Fixed: a refused sensor approval says why

- Approving a sensor with networks outside the private ranges showed only "Could not approve the sensor". The reason now shows under "Networks it scans" (private networks only, no wider than /8), with the field focused; any other refusal the pairing flow has no words for shows the server's own reason.
- Docs: none (error wording only; the allowed ranges are already listed in the field's hint and the sensor pairing guide)
