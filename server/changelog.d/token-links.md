### Security: an access token in a link is masked also as the user name

- In a link such as `https://TOKEN@git.example.com/app.git` or `https://TOKEN:x-oauth-basic@...` the token stands as the user name. It is masked now in every text that leaves the platform and in the log, like a password in a link. User names such as `git` or `oauth2` stay readable.

- Docs: server/docs/architecture/ai-context-masking.md
