### Fixed: A proxy's refusal is no longer reported as a bad token

- When the outbound proxy refused a connection, a code host or tracker could show "authentication failed". It now says that the platform's network did not allow the connection and that the token was not checked.
- A proxy that allows destinations by name and refuses addresses is now asked once more by name, for the destinations that may go by name. Outbound connections shows which proxy decides by name.
- A proxy that only offers a Windows sign-in (NTLM or Kerberos) is named as such.
- Docs: docs/architecture/outbound-requests.md
