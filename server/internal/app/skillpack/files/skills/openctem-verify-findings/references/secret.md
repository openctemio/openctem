# A leaked secret

OpenCTEM sends the file and the line, never the value. That is intended: do not ask for it. A ticket may hold the value by mistake: do not repeat it, and tell the person that it stands there and in the history of the ticket.

## Never

- Never write the value, or a part of it, into an answer, a comment, a note, a file or a command.
- Never use it: no sign-in, no request to the service "to see if it works". That is for its owner.

## Collect

- File, line, title (which kind of secret) and history.
- Judge it from its kind and its shape: the title, the rule and the description that OpenCTEM sends.
- With the repository here: read at most the one reported line (`git cat-file blob <commit>:<path> | sed -n <line>p` gives only that line), only to see what kind of text it is. Describe it in words ("a key with the prefix of a cloud provider", "the word changeme"). Never print it.
- Do not look for the hidden value in other findings, in the repository or in its history.
- The finding carries no description and you cannot read that line: tell the person to scan the repository again with the current CI runner or sensor. Cannot read the repository at all: say what is missing, as `repository.md` says.
- Is it in the code that is delivered or public? A secret that was removed from the file is still in the history and still leaked.

## Decide

| Result | Evidence it needs |
|---|---|
| real | The text has the form of a real key or password and is no known sample. You do not need to know whether it still works |
| false positive, `test_or_example_code` | It is a placeholder or the sample of the public documentation, and nothing accepts it |
| false positive, `detection_error` | It is not a secret: a checksum, a public key, an id, the name of a variable |
| needs a person | It is a password for a test system: only its owner knows where else it is used |
| not enough data | The finding does not describe the text and you cannot read the line. Say to scan again |

Next step for a real one, in this order: the owner replaces the secret at the service, then it is taken out of the code and read from a secret store, then the owner looks for its use by others. Removing the line alone fixes nothing.
