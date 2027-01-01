### Fixed: an overloaded sensor host and three scan refusals are explained

- A sensor whose host has been overloaded for ten minutes or more now says so
  in the sensor list, in its health checks and in the Needs attention count:
  new jobs wait until the host has room.
- A scan refused because no sensor of the zone allows internal targets, because
  the zone's sensors may not scan yet, or because the address is in several
  zones now says which, with the next step, instead of listing the targets as
  not valid.
- The message for internal targets names the current command for the sensor's
  host.
- Docs: none (interface and message wording; no setting or behaviour changes)
