### Changed: values that look like credentials are masked in a finding's code

- In the code of a finding, a value that stands after a name such as password, token, secret or API key is masked, with and without quotes, in configuration files, scripts and source code. The name and the rest of the line stay readable.
- This holds for the finding, its data flow, sources, evidence and proposed fix, and for what goes to an AI model. The server does it, so CI jobs and sensors need no update.
- "Secret values too" for an AI model is about the title and description of a finding. Passwords, keys and tokens in lines of code go to no model.
- Findings keep their identity, status and decisions.
- Host names in text for an AI model are masked whatever sign stands before them.
- Docs: server/docs/architecture/code-scanning.md
