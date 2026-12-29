### Improved: the page for connecting AI applications knows its own address

- Every command holds the public address of the installation, also when the page was opened at another one, and a line says so.
- The applications stand in two groups: those that run on your computer, and those that call from the internet. For the second group the page says when they cannot reach the address, because it is internal or has a port other than 443.
- An installation with its own certificate shows a first step to trust it: the download, the SHA-256 to compare with an administrator, and the command for the chosen application.
- An application that needs a client id shows the one your organization registered, or whom to ask. Where the public address has no https, the page says that signing in is off instead of showing steps that cannot work.
- **Test connection** says when the server publishes another address, and "It does not connect?" covers certificates, applications on the internet and descriptions that could not be read.
- API: `GET /api/v1/mcp-access/status` gains `address`, `address_internal`, `sign_in` and `private_ca`.
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md
