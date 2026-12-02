### Fixed: CI images reused by the age rule no longer fail the run minutes later

- The check that treats a CI image older than 6 hours as missing was applied again each time a run looked the image up. An image just under 6 hours old was reused at the start of a run, then judged too old when the run collected its digests, and the run failed with "no verified image". The run now measures the age against one moment, set when it decides what to build, so an image that was fresh at that point stays usable to the end of the run. Digests are still checked against their build attestation on every lookup.
- A rebuilt image now carries its real build time in an image label. A build served wholly from the layer cache (the api image) kept the build time of the first build, so it was rejected as too old right after being rebuilt and every run failed with "no verified image" until its content changed.
- Docs: server/docs/development/ci-cd.md
