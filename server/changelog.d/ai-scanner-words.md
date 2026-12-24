### Changed: the AI model also reads the scanner's message and the advice on the fix

- For findings in code the model gets what the scanner says about the place, where the organization lets lines of code be sent, and for every finding the advice on the fix. Both are treated as untrusted text, masked like the rest, and cannot prove a false positive.
- A leaked secret sends neither, and keys and tokens in known forms are removed first.
- Docs: server/docs/architecture/ai-context-masking.md
