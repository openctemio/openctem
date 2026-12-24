### Added: the AI connection test finds the models and checks the length

- The test reads which models the server has and offers their names. A server at your own address can be tested without a model; if it has only one, that one is filled in.
- At your own address the test also says whether a question as long as a typical finding fits. Some servers cut a longer one without an error.
- The test says when a model is still loading, and waits up to 50 seconds for a server at your own address. Before, the page and the API ended it after 30.
- API: both AI connection tests answer with `models`, `model` and `window`; new codes `model_loading` and `choose_model`.
- Docs: server/docs/architecture/ai-triage.md (What a test finds out)
