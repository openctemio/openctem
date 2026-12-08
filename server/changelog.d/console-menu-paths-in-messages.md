### Fixed: messages name the current console menu paths

- The feed status banner and the vulnerability feed mirror hint, the AI settings notice, the access requests empty
  state, the environment variable reference and three how-tos pointed at "System > Threat intelligence",
  "System > Private networks", "System > AI provider" and "System > Sign-up". They now name the console menu as it is:
  Sensors and scanning > Threat intelligence, Settings > General > Private networks, Settings > AI > AI provider,
  Settings > Sign-up; the console notice on pending SSO changes names Settings › Sign-in and oversight › Sign-in ›
  Joining › SSO changes, where owners approve them (en and vi). The server README, the installer message and
  `.env.example` use the same paths.
- Docs: server/docs/configuration/environment-variables.md, server/docs/how-to/connect-ci-pipelines.md
