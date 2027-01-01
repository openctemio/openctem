### Added: the approval proposes the role of a sensor that brings in outside results

- `/activate?code=...&for=external-scanning` preselects the role "collector running edge_sync" and says what it allows.
  The approver can change it; the link alone approves nothing, and the role the approver submits is the one recorded.
- Docs: https://docs.openctem.io/sensors/external-scanning/

### Security: accounts of a program-file install never use id 999

- The sensor container runs as uid and gid 999. The accounts of an install from program files now have fixed ids (971
  to 974).
- **Upgrade note:** an account that already exists keeps its id. Check none is 999 and change it as the binary install
  guide says.
- Docs: https://docs.openctem.io/install/binaries/
