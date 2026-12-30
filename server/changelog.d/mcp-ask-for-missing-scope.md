### Changed: an AI application connected to read only can ask to do more

- The application now sees the tools you could allow it, marked "Not allowed for this connection yet". Calling one changes nothing: an application that supports it asks you on the sign-in page.
- It asks for the smallest permission that covers the tool, together with those it has, so allowing it takes nothing away. Before, it could ask for "Make changes you may make yourself" to add one comment.
- The same permission is asked for once in ten minutes. After that the application tells you in words what is missing.
- Tools you may not use, or that your organization keeps from AI, are still not shown. API keys and sign-in with a code work as before.
- The permission to propose decisions on findings now says that it also lets the application withdraw them.
- Docs: server/docs/architecture/mcp-authorization.md
