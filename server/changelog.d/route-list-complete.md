### Fixed: the sensor protocol document lists every address sensors call

- Six addresses were missing: the content packs a sensor downloads, the secrets of a task, and the proxy report. They are
  described now, and a check compares the list with the routes the server starts with.
- Docs: none (server/api/openapi/sensor-protocol-v2.yaml is the document)
