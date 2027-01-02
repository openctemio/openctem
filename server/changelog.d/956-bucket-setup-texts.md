### Added: the texts that set up a bucket drop-off point

- `POST /api/v1/integrations/edge-links/bucket-setup` takes a bucket, a region and, for a server that is not AWS, its
  https address, and returns the bucket policy, the 30 day cleanup rule, both settings files and, for AWS, a script for
  your own cloud shell that makes the bucket and two users and prints their keys there.
- It takes no key, returns none and stores nothing; a field that would carry a key is refused.
- The AWS script makes nothing when the bucket or a user is already there. Regions outside the standard AWS partition
  are refused; give their endpoint instead.
- Docs: https://docs.openctem.io/sensors/external-scanning/bucket/
