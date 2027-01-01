### Fixed: the relay key goes into the volume of the sensor that uses it

- On the direct ways (`tunnel`, `public`) the returned key command always named the ordinary sensor's data volume. A
  sensor installed to bring in outside results has its own volume; the command now uses it when the host has one.
- Docs: https://docs.openctem.io/sensors/external-scanning/wireguard/
