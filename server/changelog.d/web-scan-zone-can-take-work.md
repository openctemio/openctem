### Fixed: the scan zones table says how many sensors can take work

- Scan zones: a zone's row says "1/1 sensors can take work" instead of "1/1 sensors online". The figure always counted the sensors that can take work, which includes a degraded or late one, so it no longer contradicts the sensor's amber dot. The sensor's state stays on hover and for screen readers.
