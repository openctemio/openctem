### Changed: Add sensor opens on one command

- Add sensor shows one line to run on the host and a field for the code the host prints. Nothing is asked first. "Show every step" and the other ways to install (Compose, Kubernetes, Linux service, several on one host, API key) are one click away. This needs sensor v0.45.0; until your platform installs it, Add sensor works as before.
- Approving a sensor asks for the fingerprint, its name and your re-verification. The sensor starts with passive work only. Networks, scope and active scanning are set in the next step, once it is online.
- The buttons of the review stay in sight while its content scrolls, also in a re-pair and in the approval of an enrollment. A readiness row that is not done yet is named by what to do ("Assign networks"), no longer by the finished fact.
- The review warns when the host runs a sensor release the platform no longer supports.
- Settings, Scanning, Sensor job safety: an organization can turn the one-line command off.
- Docs: server/docs/architecture/sensor-pairing.md
