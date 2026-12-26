### Changed: the assistant's API says more about an answer

- An answer can list up to five of the records it read. Their severity, asset and due date come from the record, never from the AI model.
- An answer says how much was read ("20 of 30"), and links to the findings list with the same filter when that list has the same total.
- When a question needs a permission the person lacks, the answer names it. It does not say whether there is any data.
- Each way a question can fail has its own code, and says whether the question counted. A failure of the AI provider does not count.
- The filter of the open findings list can be sent with a question. A text typed into the search is refused.
- The names of sensors and scans are masked before they reach the AI provider.
- The status tells an administrator that AI or the assistant is not set up yet (`offer_setup`), unless an administrator chose to leave it off.
- Docs: server/docs/architecture/ai-assistant.md
