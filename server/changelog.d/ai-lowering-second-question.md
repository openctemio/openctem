### Behaviour change: AI files fewer false-positive requests, and only checked ones

- An AI's false positive or lower severity becomes a request only when it quotes the code location (or, for a severity, that the finding is not reachable from the internet) and when the AI, asked a second time without the finding's own text, comes to the same opinion. Otherwise the opinion is "unsure", asks for a person, and the timeline says why.
- **Upgrade note:** expect fewer false-positive requests filed by AI. Findings without a code location (web, network, most imports) no longer get one, and the opinions of AI workers become comments that ask a person to decide. A finding's text is written by scanners, pages and reporters and can say anything, so an opinion that rests only on that text files no request.
- The second question is asked only when a request would be filed; it counts toward the monthly budget and the usage figures. A person decides every request, as before.
- What stops an AI agent's run is read again after the second question, so an AI agent paused meanwhile files nothing.
- Docs: server/docs/architecture/ai-triage.md
